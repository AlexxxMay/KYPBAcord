package org.kypbacord.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;

/**
 * KYPBAcord для Android (0.0.1): тонкая WebView-обёртка над интерфейсом сопряжённого
 * устройства (десктопный KYPBAcord с флагом --lan-ui или тот же хост в локальной сети).
 * Нативная часть Rust-ядра в APK 0.0.1 не встраивается: Android выступает участником чата
 * через тот же защищённый интерфейс (токен сессии + шифрованный канал десктоп↔десктоп).
 * Полноценное нативное Android-ядро — в дорожной карте (см. README).
 */
public class MainActivity extends Activity {

    private static final String PREFS = "kypbacord";
    private static final String KEY_URL = "url";
    private static final String KEY_TOKEN = "token";
    private static final int REQ_PERMISSIONS = 1001;
    private static final int REQ_FILE_CHOOSER = 1002;

    private WebView webView;
    private View customView;
    private WebChromeClient.CustomViewCallback customViewCallback;
    private ValueCallback<Uri[]> fileChooserCallback;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        webView = new WebView(this);
        webView.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(webView);

        requestMediaPermissions();
        configureWebView();
        loadStoredUrl();
    }

    @SuppressLint("SetJavaScriptEnabled")
    private void configureWebView() {
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        // MIXED_CONTENT_COMPATIBLE (=0): в стабе SDK 35 констант MIXED_CONTENT_* нет, используем литерал.
        s.setMixedContentMode(0);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);

        webView.setWebViewClient(new WebViewClient());
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(PermissionRequest request) {
                // Пользователь уже дал приложению разрешения камеры/микрофона при запуске;
                // страница — только сопряжённое устройство пользователя.
                request.grant(request.getResources());
            }

            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                               FileChooserParams params) {
                if (fileChooserCallback != null) {
                    fileChooserCallback.onReceiveValue(null);
                }
                fileChooserCallback = callback;
                Intent intent;
                try {
                    intent = params.createIntent();
                } catch (Exception e) {
                    intent = new Intent(Intent.ACTION_GET_CONTENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("*/*");
                }
                try {
                    startActivityForResult(intent, REQ_FILE_CHOOSER);
                } catch (Exception e) {
                    fileChooserCallback = null;
                    return false;
                }
                return true;
            }

            @Override
            public void onShowCustomView(View view, CustomViewCallback callback) {
                if (customView != null) {
                    callback.onCustomViewHidden();
                    return;
                }
                customView = view;
                customViewCallback = callback;
                addContentView(view, new ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
                webView.setVisibility(View.GONE);
            }

            @Override
            public void onHideCustomView() {
                hideCustomView();
            }
        });

        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition,
                                        String mimeType, long contentLength) {
                DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
                String cookies = CookieManager.getInstance().getCookie(url);
                if (cookies != null) req.addRequestHeader("Cookie", cookies);
                String token = prefs().getString(KEY_TOKEN, "");
                if (!token.isEmpty() && !url.contains("token=")) {
                    req.addRequestHeader("X-Kypbacord-Token", token);
                }
                req.setMimeType(mimeType);
                req.setDestinationInExternalPublicDir("Download", "kypbacord-file");
                req.allowScanningByMediaScanner();
                req.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                try {
                    dm.enqueue(req);
                    Toast.makeText(MainActivity.this, "Скачивание файла…", Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "Не удалось скачать файл", Toast.LENGTH_SHORT).show();
                }
            }
        });
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private void loadStoredUrl() {
        String base = prefs().getString(KEY_URL, "http://192.168.1.10:4778/");
        String token = prefs().getString(KEY_TOKEN, "");
        webView.loadUrl(buildUrl(base, token));
    }

    private String buildUrl(String base, String token) {
        if (base == null || base.isEmpty()) base = "http://192.168.1.10:4778/";
        if (token == null || token.isEmpty()) return base;
        if (base.contains("token=")) return base;
        return base + (base.contains("?") ? "&" : "?") + "token=" + token;
    }

    private void requestMediaPermissions() {
        requestPermissions(new String[]{
                Manifest.permission.CAMERA,
                Manifest.permission.RECORD_AUDIO
        }, REQ_PERMISSIONS);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        menu.add(0, 1, 0, "Адрес устройства и токен");
        menu.add(0, 2, 0, "Обновить");
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == 2) {
            webView.reload();
            return true;
        }
        if (item.getItemId() == 1) {
            showConnectionDialog();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void showConnectionDialog() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, pad);

        EditText urlInput = new EditText(this);
        urlInput.setHint("http://192.168.1.10:4778/");
        urlInput.setSingleLine(true);
        urlInput.setText(prefs().getString(KEY_URL, "http://192.168.1.10:4778/"));
        layout.addView(urlInput);

        EditText tokenInput = new EditText(this);
        tokenInput.setHint("Токен интерфейса (с экрана входа десктопного KYPBAcord)");
        tokenInput.setSingleLine(true);
        tokenInput.setText(prefs().getString(KEY_TOKEN, ""));
        layout.addView(tokenInput);

        new AlertDialog.Builder(this)
                .setTitle("Сопряжённое устройство")
                .setMessage("Укажите адрес интерфейса KYPBAcord на хосте (десктоп должен быть запущен с --lan-ui) и токен из окна входа этого устройства.")
                .setView(layout)
                .setPositiveButton("Подключиться", (dialog, which) -> {
                    String url = urlInput.getText().toString().trim();
                    String token = tokenInput.getText().toString().trim();
                    prefs().edit().putString(KEY_URL, url).putString(KEY_TOKEN, token).apply();
                    webView.loadUrl(buildUrl(url, token));
                })
                .setNegativeButton("Отмена", null)
                .show();
    }

    private void hideCustomView() {
        if (customView == null) return;
        if (customView.getParent() instanceof ViewGroup) {
            ((ViewGroup) customView.getParent()).removeView(customView);
        }
        customView = null;
        if (customViewCallback != null) {
            customViewCallback.onCustomViewHidden();
            customViewCallback = null;
        }
        webView.setVisibility(View.VISIBLE);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER) {
            Uri[] results = null;
            if (resultCode == Activity.RESULT_OK && data != null) {
                results = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
            }
            if (fileChooserCallback != null) {
                fileChooserCallback.onReceiveValue(results);
                fileChooserCallback = null;
            }
        }
    }

    @Override
    public void onBackPressed() {
        if (customView != null) {
            hideCustomView();
            return;
        }
        if (webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        webView.onPause();
    }

    @Override
    protected void onResume() {
        super.onResume();
        webView.onResume();
    }

    @Override
    protected void onDestroy() {
        if (fileChooserCallback != null) {
            fileChooserCallback.onReceiveValue(null);
            fileChooserCallback = null;
        }
        webView.destroy();
        super.onDestroy();
    }
}
