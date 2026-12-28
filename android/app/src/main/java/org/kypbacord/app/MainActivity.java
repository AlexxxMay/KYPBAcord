package org.kypbacord.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.DownloadManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;

/**
 * KYPBAcord для Android — автономное приложение.
 *
 * Rust-ядро KYPBAcord вшито в APK как нативная библиотека (libkypbacord.so) и запускается
 * прямо в процессе приложения (метод nativeStart): оно поднимает локальный интерфейс
 * на 127.0.0.1, а WebView показывает его. Никакого внешнего устройства, браузера
 * или сетевого адреса вводить не нужно: приложение само может быть хостом чата
 * или подключаться к другому устройству — как десктопная версия.
 */
public class MainActivity extends Activity {

    private static final int REQ_PERMISSIONS = 1001;
    private static final int REQ_FILE_CHOOSER = 1002;
    private static final int DEFAULT_UI_PORT = 4778;

    static {
        try {
            System.loadLibrary("kypbacord");
        } catch (UnsatisfiedLinkError e) {
            // Библиотека не нашлась для ABI этого устройства — покажем понятную ошибку при запуске.
            android.util.Log.e("KYPBAcord", "libkypbacord.so not loaded", e);
        }
    }

    /** Запуск встроенного ядра. Возвращает "<порт>:<токен интерфейса>" или "" при ошибке. */
    private native String nativeStart(String configDir);

    private WebView webView;
    private LinearLayout loadingBox;
    private LinearLayout errorBox;
    private TextView errorText;
    private View customView;
    private WebChromeClient.CustomViewCallback customViewCallback;
    private ValueCallback<Uri[]> fileChooserCallback;
    private volatile String uiToken = "";
    private volatile int uiPort = DEFAULT_UI_PORT;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildLayout();
        requestMediaPermissions();
        configureWebView();
        startCoreAndLoad();
    }

    private void buildLayout() {
        FrameLayout root = new FrameLayout(this);
        root.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.setBackgroundColor(Color.parseColor("#1e1f22"));

        webView = new WebView(this);
        webView.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.addView(webView);

        loadingBox = new LinearLayout(this);
        loadingBox.setOrientation(LinearLayout.VERTICAL);
        loadingBox.setGravity(Gravity.CENTER);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.gravity = Gravity.CENTER;
        loadingBox.setLayoutParams(lp);
        ProgressBar progress = new ProgressBar(this);
        progress.setIndeterminateTintList(ColorStateList.valueOf(Color.parseColor("#5865f2")));
        loadingBox.addView(progress);
        TextView loadingText = new TextView(this);
        loadingText.setText("Запуск KYPBAcord…");
        loadingText.setTextColor(Color.parseColor("#dbdee1"));
        loadingText.setPadding(0, (int) (12 * getResources().getDisplayMetrics().density), 0, 0);
        loadingBox.addView(loadingText);
        root.addView(loadingBox);

        errorBox = new LinearLayout(this);
        errorBox.setOrientation(LinearLayout.VERTICAL);
        errorBox.setGravity(Gravity.CENTER);
        errorBox.setPadding((int) (24 * getResources().getDisplayMetrics().density), 0,
                (int) (24 * getResources().getDisplayMetrics().density), 0);
        errorBox.setVisibility(View.GONE);
        FrameLayout.LayoutParams lpErr = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lpErr.gravity = Gravity.CENTER;
        errorBox.setLayoutParams(lpErr);
        TextView errorTitle = new TextView(this);
        errorTitle.setText("Не удалось открыть KYPBAcord");
        errorTitle.setTextSize(20);
        errorTitle.setTextColor(Color.WHITE);
        errorTitle.setGravity(Gravity.CENTER);
        errorBox.addView(errorTitle);
        errorText = new TextView(this);
        errorText.setTextColor(Color.parseColor("#dbdee1"));
        errorText.setGravity(Gravity.CENTER);
        errorText.setPadding(0, (int) (10 * getResources().getDisplayMetrics().density), 0,
                (int) (16 * getResources().getDisplayMetrics().density));
        errorBox.addView(errorText);
        Button retryButton = new Button(this);
        retryButton.setText("Повторить запуск");
        retryButton.setOnClickListener(v -> {
            errorBox.setVisibility(View.GONE);
            loadingBox.setVisibility(View.VISIBLE);
            startCoreAndLoad();
        });
        errorBox.addView(retryButton);
        root.addView(errorBox);

        setContentView(root);
    }

    /** Запускает (или находит запущенным) встроенное ядро и открывает его интерфейс. */
    private void startCoreAndLoad() {
        new Thread(() -> {
            String result = "";
            try {
                File cfgDir = new File(getFilesDir(), "kypbacord");
                //noinspection ResultOfMethodCallIgnored
                cfgDir.mkdirs();
                result = nativeStart(cfgDir.getAbsolutePath());
            } catch (Throwable t) {
                android.util.Log.e("KYPBAcord", "nativeStart failed", t);
                result = "";
            }
            final String res = result == null ? "" : result;
            runOnUiThread(() -> {
                int colon = res.indexOf(':');
                if (colon <= 0) {
                    showError("Встроенное ядро не смогло запуститься. "
                            + "Попробуйте нажать «Повторить запуск» или переустановить приложение.");
                    return;
                }
                try {
                    uiPort = Integer.parseInt(res.substring(0, colon));
                } catch (NumberFormatException e) {
                    uiPort = DEFAULT_UI_PORT;
                }
                uiToken = res.substring(colon + 1);
                webView.loadUrl("http://127.0.0.1:" + uiPort + "/?token=" + uiToken);
            });
        }).start();
    }

    private void showError(String message) {
        loadingBox.setVisibility(View.GONE);
        errorText.setText(message);
        errorBox.setVisibility(View.VISIBLE);
        webView.setVisibility(View.GONE);
    }

    private void hideErrorAndLoading() {
        errorBox.setVisibility(View.GONE);
        loadingBox.setVisibility(View.GONE);
        webView.setVisibility(View.VISIBLE);
    }

    @SuppressLint("SetJavaScriptEnabled")
    private void configureWebView() {
        android.webkit.WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        // MIXED_CONTENT_COMPATIBLE (=0): в стабе SDK 35 констант MIXED_CONTENT_* нет, используем литерал.
        s.setMixedContentMode(0);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
                super.onPageStarted(view, url, favicon);
                if (url.startsWith("http://127.0.0.1")) {
                    loadingBox.setVisibility(View.VISIBLE);
                    errorBox.setVisibility(View.GONE);
                }
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                hideErrorAndLoading();
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request,
                                        WebResourceError error) {
                super.onReceivedError(view, request, error);
                if (!request.isForMainFrame()) return;
                // Вместо системной страницы «Не удалось открыть веб-страницу» —
                // собственное объяснение и кнопка повтора.
                CharSequence desc = error.getDescription();
                showError("Локальный интерфейс KYPBAcord временно недоступен"
                        + (desc != null ? " (" + desc + ")" : "")
                        + ".\n\nЯдро приложения работает внутри Android и должно запускаться "
                        + "автоматически — нажмите «Повторить запуск».");
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(PermissionRequest request) {
                // Пользователь уже дал приложению разрешения камеры/микрофона при запуске;
                // страница — локальный интерфейс самого приложения.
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
                String token = uiToken;
                if (token != null && !token.isEmpty() && !url.contains("token=")) {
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

    private void requestMediaPermissions() {
        requestPermissions(new String[]{
                Manifest.permission.CAMERA,
                Manifest.permission.RECORD_AUDIO
        }, REQ_PERMISSIONS);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        menu.add(0, 1, 0, "Обновить экран");
        menu.add(0, 2, 0, "Перезапустить ядро");
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == 1) {
            webView.reload();
            return true;
        }
        if (item.getItemId() == 2) {
            loadingBox.setVisibility(View.VISIBLE);
            errorBox.setVisibility(View.GONE);
            startCoreAndLoad();
            return true;
        }
        return super.onOptionsItemSelected(item);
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
        // Встроенное ядро продолжает работать в процессе приложения:
        // интерфейс снова подключится при следующем запуске экрана (токен тот же).
        super.onDestroy();
    }
}
