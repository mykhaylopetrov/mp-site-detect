<?php
// Спільний шаблон головної. Очікує: $t (масив мови), $lang ('uk'|'en').
// Використовується і коренем проєкту, і /en/. Функціонал один: api/* + assets/* (шляхи через $base).
if (!isset($t) || !isset($lang)) { http_response_code(500); exit('lang missing'); }
require_once dirname(__DIR__) . '/src/SpamProtection.php';
use App\SpamProtection;
$spamProtection = new SpamProtection();
$csrfToken = $spamProtection->generateToken();

$e = function($s){ return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); };
// Базовий URL-шлях проєкту: працює і в корені домену (/), і в підпапці (/mp-site-detect/).
// UK entry: SCRIPT_NAME=.../index.php → dirname; EN entry: .../en/index.php → dirname(dirname).
$scriptDir = str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/'));
$base = ($lang === 'en') ? dirname($scriptDir) : $scriptDir;
if ($base === '/' || $base === '.' || $base === '\\') $base = '';
$base = rtrim($base, '/');
$homeUrl = $base . '/';
$enUrl = $base . '/en/';
$otherLang = ($lang === 'uk') ? 'en' : 'uk';
$selfUrl = ($lang === 'uk') ? $homeUrl : $enUrl;

// Canonical — визначається автоматично, без хардкоду домену.
$scheme = 'http';
if ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https')) {
    $scheme = 'https';
}
$host = preg_replace('/[^a-zA-Z0-9.\-:]/', '', (string)($_SERVER['HTTP_HOST'] ?? ''));
$path = parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
if (!is_string($path) || $path === '') {
    $path = '/';
}
// /index.php → / , щоб не дублювати канонічний URL
$path = (string)preg_replace('#/index\.php$#', '/', $path);
$canonicalUrl = $scheme . '://' . $host . $path;
// Посилання на головну (корінь поточного домену) — без хардкоду.
$brandUrl = $scheme . '://' . $host . '/' . ($lang === 'en' ? 'en/' : '');
// Перехід між мовами не губить сайт: ?url= підставляється в поле вводу.
$prefillUrl = '';
if (!empty($_GET['url'])) {
    $s = trim((string)$_GET['url']);
    if (strlen($s) <= 253 && preg_match('{^[A-Za-z0-9._~:/?#\[\]@!$&\'()*+,;=%-]+$}', $s)) $prefillUrl = $s;
}
$year = date('Y');
$faqJsonLd = array_map(function($item){
    return ['@type' => 'Question', 'name' => strip_tags($item['q']), 'acceptedAnswer' => ['@type' => 'Answer', 'text' => strip_tags($item['a'])]];
}, $t['faq']);
$stepOrder = ['meta', 'location', 'hosting', 'whois', 'cms', 'frameworks', 'server', 'pagespeed'];
?>
<!DOCTYPE html>
<html lang="<?= $e($t['code']) ?>">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="<?= $e($t['meta_description']) ?>">
    <meta name="keywords" content="<?= $e($t['meta_keywords']) ?>">
    <meta name="robots" content="index, follow">
    <link rel="canonical" href="<?= htmlspecialchars($canonicalUrl, ENT_QUOTES, 'UTF-8') ?>">
    <link rel="alternate" hreflang="uk" href="<?= $e($homeUrl) ?>">
    <link rel="alternate" hreflang="en" href="<?= $e($enUrl) ?>">
    <meta property="og:type" content="website">
    <meta property="og:locale" content="<?= $e($t['og_locale']) ?>">
    <meta property="og:url" content="<?= htmlspecialchars($canonicalUrl, ENT_QUOTES, 'UTF-8') ?>">
    <meta property="og:title" content="<?= $e($t['og_title']) ?>">
    <meta property="og:description" content="<?= $e($t['og_description']) ?>">
    <meta name="theme-color" content="#1f1147">
    <script type="application/ld+json">
    {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": <?= json_encode($faqJsonLd, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) ?>
    }
    </script>
    <meta name="csrf-token" content="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
    <title><?= $e($t['meta_title']) ?></title>
    <link rel="preconnect" href="https://cdnjs.cloudflare.com">
    <link rel="stylesheet" href="<?= $e($base) ?>/assets/css/style.css?v=21">
    <link rel="icon" href="<?= $e($base) ?>/assets/img/logo-512x512.png">
</head>
<body class="page">
    <header class="header">
        <div class="header__container">
            <div class="header__main">
                <div class="header__logo">
                    <div class="header__brand"><img src="<?= $e($base) ?>/assets/img/logo-512x512.png" alt="<?= $e($t['brand_alt']) ?>"></div>
                    <span class="header__name"><?= $e($t['header_name']) ?> | <a class="header__link" href="<?= htmlspecialchars($brandUrl, ENT_QUOTES, 'UTF-8') ?>" target="_blank" rel="noopener">thePetrov.com</a></span>
                </div>
                <p class="header__subtitle"><?= $e($t['header_subtitle']) ?></p>
            </div>
            <div class="header__lang lang-switch" role="navigation" aria-label="Language">
                <?php if ($lang === 'uk'): ?>
                    <span class="lang-active">UA</span> | <a id="langLink" href="<?= $e($enUrl) ?>" hreflang="en">EN</a>
                <?php else: ?>
                    <a id="langLink" href="<?= $e($homeUrl) ?>" hreflang="uk">UA</a> | <span class="lang-active">EN</span>
                <?php endif; ?>
            </div>
        </div>
    </header>

    <main class="main">
        <section class="hero">
            <div class="hero__container">
                <h1 class="hero__title"><?= $t['hero_title'] ?></h1>
                <p class="hero__text">
                    <?= $t['hero_text'] ?>
                </p>
            </div>
        </section>

        <section class="checker" aria-labelledby="checker-title">
            <div class="checker__container">
                <h2 class="visually-hidden" id="checker-title"><?= $e($t['checker_a11y']) ?></h2>

                <form class="form" id="check-form" novalidate>
                    <div class="form__group">
                        <label class="form__label" for="url-input"><?= $e($t['form_label']) ?></label>
                        <div class="form__row">
                            <input
                                class="form__input"
                                type="text"
                                id="url-input"
                                name="url"
                                placeholder="<?= $e($t['form_placeholder']) ?>"
                                value="<?= $e($prefillUrl) ?>"
                                autocomplete="off"
                                spellcheck="false"
                                autocapitalize="off"
                                required
                            >
                            <button class="form__button" type="submit" id="check-btn">
                                <span class="form__button-text"><?= $e($t['form_button']) ?></span>
                                <span class="form__button-loader" aria-hidden="true"></span>
                            </button>
                        </div>
                        <div class="form__hint"><?= $e($t['form_hint_prefix']) ?> <button type="button" class="form__example" data-example="2ip.ua">2ip.ua</button>, <button type="button" class="form__example" data-example="wordpress.org">wordpress.org</button>, <button type="button" class="form__example" data-example="laravel.com">laravel.com</button></div>
                    </div>

                    <div class="form__honeypot" aria-hidden="true">
                        <label for="website_url"><?= $e($t['honeypot_label']) ?></label>
                        <input type="text" id="website_url" name="website_url" tabindex="-1" autocomplete="off" inputmode="none">
                    </div>
                    <input type="hidden" name="csrf_token" id="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
                    <input type="hidden" name="js_token" id="js_token" value="">
                    <input type="hidden" name="form_loaded_at" id="form_loaded_at" value="<?= (int)(microtime(true) * 1000) ?>">
                </form>

                <div class="status status--error" id="status-error" hidden role="alert">
                    <p class="status__text" id="status-error-text"></p>
                </div>

                <article class="results" id="results" hidden>
                    <header class="results__header">
                        <div class="results__heading">
                            <h2 class="results__title" id="results-domain"></h2>
                            <p class="results__subtitle" id="results-title"></p>
                            <p class="results__meta">
                                <span class="results__meta-item"><span class="results__meta-label"><?= $e($t['results_ip']) ?></span> <code id="results-ip">…</code></span>
                                <span class="results__meta-item"><span class="results__meta-label"><?= $e($t['results_checked']) ?></span> <time id="results-date">…</time></span>
                                <span class="results__meta-item results__meta-item--badge" id="results-cached" hidden>
                                    <span class="results__cached-badge" title="<?= $e($t['cached_badge_title']) ?>">
                                        <svg viewBox="0 0 24 24" width="14" height="14" fill="currentColor" aria-hidden="true">
                                            <path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm4.2 7.6-5.5 5.5a1 1 0 0 1-1.4 0l-3-3a1 1 0 0 1 1.4-1.4L10 13.2l4.8-4.8a1 1 0 0 1 1.4 1.4z"/>
                                        </svg>
                                        <?= $e($t['cached_badge']) ?>
                                    </span>
                                    <span class="results__cached-age" id="results-cached-age"></span>
                                </span>
                            </p>
                        </div>
                        <div class="results__actions">
                            <button class="results__refresh-btn" id="refresh-btn" type="button" title="<?= $e($t['refresh_title']) ?>">
                                <svg class="results__refresh-icon" viewBox="0 0 24 24" width="16" height="16" fill="currentColor" aria-hidden="true">
                                    <path d="M17.65 6.35A7.95 7.95 0 0 0 12 4a8 8 0 1 0 7.5 10.5.75.75 0 0 0-1.4-.5A6.5 6.5 0 1 1 12 5.5c1.7 0 3.22.66 4.4 1.73L14 9.5h7v-7l-2.35 2.85z"/>
                                </svg>
                                <span><?= $e($t['refresh']) ?></span>
                            </button>
                            <button class="results__pdf-btn" id="pdf-btn" type="button" disabled>
                                <svg class="results__pdf-icon" viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true">
                                    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6zm0 7V3.5L19.5 9H14zM8 13h2v2H8v-2zm0 4h2v2H8v-2zm0-8h2v2H8V9zm4 0h1v2h-1V9zm4 8h-3v-2h3v2zm0-4h-3v-2h3v2zm0-4h-3V9h3v2z"/>
                                </svg>
                                <span><?= $e($t['pdf']) ?></span>
                            </button>
                        </div>
                    </header>

                    <section class="progress" id="progress" aria-label="<?= $e($t['progress_title']) ?>">
                        <h3 class="progress__title"><?= $e($t['progress_title']) ?></h3>
                        <ol class="progress__list" id="progress-list">
                            <?php foreach ($stepOrder as $step): ?>
                            <li class="progress__item" data-step="<?= $e($step) ?>">
                                <span class="progress__indicator" aria-hidden="true"></span>
                                <span class="progress__label"><?= $e($t['steps'][$step] ?? $step) ?></span>
                            </li>
                            <?php endforeach; ?>
                        </ol>
                    </section>

                    <div class="results__content" id="results-content">
                        <!-- Result cards are rendered by JS as data arrives -->
                    </div>
                </article>
            </div>
        </section>

        <section class="features">
            <div class="features__container">
                <h2 class="features__title"><?= $e($t['features_title']) ?></h2>
                <ul class="features__list">
                    <?php foreach ($t['features'] as $f): ?>
                    <li class="features__item">
                        <span class="features__icon" aria-hidden="true"><?= $e($f['icon']) ?></span>
                        <h3 class="features__heading"><?= $e($f['h']) ?></h3>
                        <p class="features__text"><?= $e($f['p']) ?></p>
                    </li>
                    <?php endforeach; ?>
                </ul>
            </div>
        </section>

        <section class="faq" aria-labelledby="faq-title">
            <div class="faq__container">
                <h2 class="faq__title" id="faq-title"><?= $e($t['faq_title']) ?></h2>
                <p class="faq__subtitle"><?= $e($t['faq_subtitle']) ?></p>
                <div class="faq__list">
                    <?php $first = true; foreach ($t['faq'] as $item): ?>
                    <details class="faq__item"<?= $first ? ' open' : '' ?>>
                        <summary class="faq__question"><?= $e($item['q']) ?></summary>
                        <p class="faq__answer"><?= $item['a'] ?></p>
                    </details>
                    <?php $first = false; endforeach; ?>
                </div>
            </div>
        </section>
    </main>

    <footer class="footer">
        <div class="footer__container">
            <p class="footer__text"><?= $e($t['footer_text']) ?> | <a class="footer__link" href="<?= htmlspecialchars($brandUrl, ENT_QUOTES, 'UTF-8') ?>" target="_blank" rel="noopener">thePetrov.com</a> &copy; <span id="year"><?= $e($year) ?></span> <?= $e($t['footer_suffix']) ?></p>
            <p class="footer__note"><?= $e($t['footer_note']) ?></p>
        </div>
    </footer>

    <script>
      window.APP_LANG = <?= json_encode($lang) ?>;
      window.APP_BASE = <?= json_encode($base, JSON_UNESCAPED_SLASHES) ?>;
      window.API_URL = <?= json_encode($base . '/api/stream.php', JSON_UNESCAPED_SLASHES) ?>;
      window.LANG_URL = <?= json_encode($otherLang === 'en' ? $enUrl : $homeUrl, JSON_UNESCAPED_SLASHES) ?>;
      window.I18N = <?= json_encode($t['js'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
    </script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js" defer></script>
    <script src="<?= $e($base) ?>/assets/js/app.js?v=20" defer></script>
</body>
</html>
