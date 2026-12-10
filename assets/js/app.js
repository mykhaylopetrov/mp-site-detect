/* =============================================================
 * MP Site Detect — Frontend logic
 * - Form submit + SSE (EventSource) to api/stream.php
 * - Progressive rendering of detected sections in BEM blocks
 * - PDF export using jsPDF
 * ============================================================= */

(() => {
    'use strict';

    /* ------------------------- I18N --------------------------------- */
    const LANG = window.APP_LANG || document.documentElement.lang || 'uk';
    const STR = window.I18N || {};
    const tr = (k) => (STR[k] !== undefined ? STR[k] : k);
    const APP_BASE = window.APP_BASE || '';
    const API_URL = window.API_URL || 'api/stream.php';

    /* ------------------------- DOM refs ----------------------------- */
    const form = document.getElementById('check-form');
    const input = document.getElementById('url-input');
    const btn = document.getElementById('check-btn');
    const statusError = document.getElementById('status-error');
    const statusErrorText = document.getElementById('status-error-text');
    const results = document.getElementById('results');
    const resultsDomain = document.getElementById('results-domain');
    const resultsTitle = document.getElementById('results-title');
    const resultsIp = document.getElementById('results-ip');
    const resultsDate = document.getElementById('results-date');
    const resultsContent = document.getElementById('results-content');
    const progressBlock = document.getElementById('progress');
    const progressList = document.getElementById('progress-list');
    const pdfBtn = document.getElementById('pdf-btn');
    const refreshBtn = document.getElementById('refresh-btn');
    const cachedBadge = document.getElementById('results-cached');
    const cachedAge = document.getElementById('results-cached-age');
    const honeypotField = document.getElementById('website_url');
    const csrfField = document.getElementById('csrf_token');
    const jsTokenField = document.getElementById('js_token');
    const formLoadedAtField = document.getElementById('form_loaded_at');
    const langLink = document.getElementById('langLink');
    const langBase = langLink ? String(langLink.getAttribute('href') || '').split('?')[0] : null;
    const syncLangLink = () => {
        if (!langLink || !langBase) return;
        const v = input.value.trim();
        langLink.setAttribute('href', v ? langBase + '?url=' + encodeURIComponent(v) : langBase);
    };
    syncLangLink();

    /* ------------------------- Spam protection init ----------------- */
    const randomHex = (len) => {
        const chars = '0123456789abcdef';
        let out = '';
        const arr = new Uint32Array(Math.ceil(len / 8));
        if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
            crypto.getRandomValues(arr);
        } else {
            for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 0xffffffff);
        }
        for (let i = 0; i < arr.length; i++) {
            out += arr[i].toString(16).padStart(8, '0');
        }
        return out.slice(0, len);
    };
    if (jsTokenField) {
        jsTokenField.value = randomHex(32);
    }

    /* ------------------------- State -------------------------------- */
    let lastResult = null;
    let lastUrl = null;
    let eventSource = null;
    let psiSource = null;
    let fromCache = false;

    /* ------------------------- Helpers ------------------------------ */
    const escapeHtml = (str) => {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    };

    const nl2br = (str) => escapeHtml(str).replace(/\n/g, '<br>');

    const formatDateTime = (iso) => {
        if (!iso) return '—';
        try {
            const d = new Date(iso);
            if (isNaN(d.getTime())) return iso;
            return d.toLocaleString(tr('locale') || 'uk-UA', {
                year: 'numeric',
                month: '2-digit',
                day: '2-digit',
                hour: '2-digit',
                minute: '2-digit',
            });
        } catch {
            return iso;
        }
    };

    /* ------------------------- Cached helpers ----------------------- */
    const formatAge = (iso) => {
        if (!iso) return '';
        const then = new Date(iso).getTime();
        if (!then || isNaN(then)) return '';
        const diffSec = Math.max(0, Math.floor((Date.now() - then) / 1000));
        if (diffSec < 60) return tr('age_now');
        if (diffSec < 3600) {
            const m = Math.floor(diffSec / 60);
            return `${m} ${tr('age_min')}`;
        }
        if (diffSec < 86400) {
            const h = Math.floor(diffSec / 3600);
            return `${h} ${tr('age_hour')}`;
        }
        const d = Math.floor(diffSec / 86400);
        return `${d} ${tr('age_day')}`;
    };

    const showCachedBadge = (cachedAt) => {
        if (!cachedBadge) return;
        cachedBadge.hidden = false;
        if (cachedAge) {
            cachedAge.textContent = cachedAt ? `· ${formatAge(cachedAt)}` : '';
        }
    };

    const hideCachedBadge = () => {
        if (!cachedBadge) return;
        cachedBadge.hidden = true;
        if (cachedAge) cachedAge.textContent = '';
    };

    const validateUrl = (value) => {
        const trimmed = (value || '').trim();
        if (!trimmed) return { ok: false, msg: tr('err_empty_url') };

        const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : 'https://' + trimmed;

        let host;
        try {
            host = new URL(normalized).hostname;
        } catch {
            return { ok: false, msg: tr('err_bad_url') };
        }

        const domainPattern = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i;
        if (!domainPattern.test(host)) {
            return { ok: false, msg: tr('err_bad_domain') };
        }

        return { ok: true, value: trimmed };
    };

    const setLoading = (on) => {
        if (on) {
            btn.classList.add('form__button--loading');
            btn.disabled = true;
            statusError.hidden = true;
        } else {
            btn.classList.remove('form__button--loading');
            btn.disabled = false;
        }
    };

    const showError = (message) => {
        statusErrorText.textContent = message;
        statusError.hidden = false;
        results.hidden = true;
    };

    const hideError = () => {
        statusError.hidden = true;
    };

    /* ------------------------- Progress list ------------------------ */
    const setStepState = (step, state) => {
        if (!progressList) return;
        const item = progressList.querySelector(`[data-step="${step}"]`);
        if (!item) return;
        item.classList.remove('progress__item--pending', 'progress__item--active', 'progress__item--done');
        item.classList.add('progress__item--' + state);
    };

    const resetProgress = () => {
        if (!progressList) return;
        progressList.querySelectorAll('.progress__item').forEach((item) => {
            item.classList.remove('progress__item--active', 'progress__item--done');
            item.classList.add('progress__item--pending');
        });
    };

    const markActiveStep = (step) => {
        if (!progressList) return;
        const order = ['meta', 'location', 'hosting', 'whois', 'cms', 'frameworks', 'server', 'pagespeed'];
        const idx = order.indexOf(step);
        if (idx < 0) return;
        // mark current and any earlier pending steps as active (current)
        for (let i = 0; i <= idx; i++) {
            const key = order[i];
            const item = progressList.querySelector(`[data-step="${key}"]`);
            if (!item) continue;
            if (item.classList.contains('progress__item--done')) continue;
            if (i === idx) {
                item.classList.remove('progress__item--pending');
                item.classList.add('progress__item--active');
            } else {
                // previous steps that haven't finished yet — mark as active while awaiting response
                if (!item.classList.contains('progress__item--active')) {
                    item.classList.remove('progress__item--pending');
                    item.classList.add('progress__item--active');
                }
            }
        }
    };

    const markStepDone = (step) => {
        if (!progressList) return;
        const item = progressList.querySelector(`[data-step="${step}"]`);
        if (!item) return;
        item.classList.remove('progress__item--pending', 'progress__item--active');
        item.classList.add('progress__item--done');
    };

    const finishProgress = () => {
        if (!progressList) return;
        progressList.querySelectorAll('.progress__item').forEach((item) => {
            item.classList.remove('progress__item--pending', 'progress__item--active');
            item.classList.add('progress__item--done');
        });
    };

    /* ------------------------- Rendering ---------------------------- */
    const renderDefinitions = (data) => {
        if (!data || Object.keys(data).length === 0) {
            return '<p class="empty">' + escapeHtml(tr('empty_info')) + '</p>';
        }
        const rows = Object.entries(data).map(([key, value]) => `
            <dt class="defs__term">${escapeHtml(key)}</dt>
            <dd class="defs__def">${nl2br(value)}</dd>
        `).join('');
        return `<dl class="defs">${rows}</dl>`;
    };

    const renderTags = (items) => {
        if (!items || items.length === 0) {
            return '<p class="empty">' + escapeHtml(tr('empty_none')) + '</p>';
        }
        return `<div class="tech-list">${items.map(item => {
            const confidence = (item.confidence || 'medium').toLowerCase();
            const tagLabel = item.category || (item.type ? item.type : null);
            const tagHtml = tagLabel
                ? `<span class="tech-item__tag tech-item__category">${escapeHtml(tagLabel)}</span>`
                : (item.confidence
                    ? `<span class="tech-item__tag tech-item__tag--${confidence}">${escapeHtml(confidence)}</span>`
                    : '');
            return `
                <div class="tech-item">
                    <div class="tech-item__head">
                        <span class="tech-item__name">${escapeHtml(item.name)}</span>
                        ${tagHtml}
                    </div>
                    ${item.description ? `<p class="tech-item__desc">${escapeHtml(item.description)}</p>` : ''}
                    ${item.site ? `<a class="tech-item__link" href="${escapeHtml(item.site)}" target="_blank" rel="noopener noreferrer">${escapeHtml(item.site)} →</a>` : ''}
                </div>
            `;
        }).join('')}</div>`;
    };

    const renderWordPress = (wp) => {
        const parts = [];
        const methodLabels = {
            body_class: tr('method_body_class'),
            plugin: tr('method_plugin'),
            html: tr('method_html'),
        };

        // Version
        // wp.version       — exact version (from generator/readme/theme_tested)
        // wp.version_min   — lower bound (from REST API or twemoji) when exact is unknown
        // wp.version_source — detection source: 'generator' | 'readme' | 'theme_tested' | 'rest_api' | 'twemoji' | 'hidden'
        // wp.version_note  — explanation for the user
        if (wp.version) {
            const sourceLabels = {
                generator: tr('src_generator'),
                readme: tr('src_readme'),
                theme_tested: tr('src_theme_tested'),
            };
            const sourceHtml = sourceLabels[wp.version_source]
                ? ` <span class="wp-version__source" title="${tr('src_title')} ${sourceLabels[wp.version_source].replace(/<[^>]+>/g, '')}">(${sourceLabels[wp.version_source]})</span>`
                : '';
            const noteHtml = wp.version_note
                ? `<div class="wp-version__note">${escapeHtml(wp.version_note)}</div>`
                : '';
            parts.push(`<div class="wp-version">
                <span class="wp-version__label">${tr('wp_version')}</span>
                <span class="wp-version__value">${escapeHtml(wp.version)}</span>${sourceHtml}
                ${noteHtml}
            </div>`);
        } else if (wp.version_min) {
            const sourceLabels = {
                rest_api: tr('src_rest'),
                twemoji: tr('src_twemoji'),
            };
            const sourceHtml = sourceLabels[wp.version_source]
                ? ` <span class="wp-version__source" title="${tr('src_title')} ${sourceLabels[wp.version_source].replace(/<[^>]+>/g, '')}">(${sourceLabels[wp.version_source]})</span>`
                : '';
            parts.push(`<div class="wp-version wp-version--approx" title="${tr('wp_version_approx_title')}">
                <span class="wp-version__label">${tr('wp_version')}</span>
                <span class="wp-version__value">≥ ${escapeHtml(wp.version_min)}</span>${sourceHtml}
                <div class="wp-version__note">${escapeHtml(wp.version_note || tr('wp_version_hidden_note'))}</div>
            </div>`);
        } else {
            const isWordpressDetected = wp.theme || wp.parent_theme || (wp.page_builders && wp.page_builders.length) || (wp.plugins && wp.plugins.length);
            if (isWordpressDetected) {
                parts.push(`<div class="wp-version wp-version--hidden" title="${tr('wp_version_hidden_title')}">
                    <span class="wp-version__label">${tr('wp_version')}</span>
                    <span class="wp-version__value">${tr('hidden_value')}</span>
                </div>`);
            }
        }

        // Active theme
        if (wp.theme) {
            const t = wp.theme;
            parts.push(`<div class="wp-theme">
                <div class="wp-theme__heading">
                    <span class="wp-theme__label">${tr('wp_theme')}</span>
                    <span class="wp-theme__name">${escapeHtml(t.name || t.slug || '—')}${
                        t.version ? ' <span class="wp-theme__version">v' + escapeHtml(t.version) + '</span>' : ''
                    }</span>
                </div>
                ${t.author ? '<div class="wp-theme__author">' + tr('wp_author') + ' ' + escapeHtml(t.author) + '</div>' : ''}
                ${t.description ? '<p class="wp-theme__desc">' + escapeHtml(t.description) + '</p>' : ''}
                ${t.homepage ? '<a class="wp-theme__link" href="' + escapeHtml(t.homepage) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(t.homepage) + ' →</a>' : ''}
                <div class="wp-theme__slug">Slug: <code>${escapeHtml(t.slug || '')}</code></div>
            </div>`);
        }

        // Parent theme
        if (wp.parent_theme) {
            const p = wp.parent_theme;
            parts.push(`<div class="wp-theme wp-theme--parent">
                <div class="wp-theme__heading">
                    <span class="wp-theme__label">${tr('wp_parent')}</span>
                    <span class="wp-theme__name">${escapeHtml(p.name || p.slug || '—')}${
                        p.version ? ' <span class="wp-theme__version">v' + escapeHtml(p.version) + '</span>' : ''
                    }</span>
                </div>
                ${p.author ? '<div class="wp-theme__author">' + tr('wp_author') + ' ' + escapeHtml(p.author) + '</div>' : ''}
                ${p.homepage ? '<a class="wp-theme__link" href="' + escapeHtml(p.homepage) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(p.homepage) + ' →</a>' : ''}
                <div class="wp-theme__slug">Slug: <code>${escapeHtml(p.slug || '')}</code></div>
            </div>`);
        }

        // Page builder(s) — there may be several (e.g., Elementor + WPBakery).
        // Gutenberg is intentionally absent here: it ships with WP core by default.
        const builders = Array.isArray(wp.page_builders)
            ? wp.page_builders
            : (wp.page_builder ? [wp.page_builder] : []);

        if (builders.length) {
            const items = builders.map((pb) => {
                const method = pb.detection ? methodLabels[pb.detection] || pb.detection : '';
                return `<div class="wp-page-builder">
                    <div class="wp-page-builder__heading">
                        <span class="wp-page-builder__name">${escapeHtml(pb.name)}</span>
                        ${method ? '<span class="wp-page-builder__method">(' + escapeHtml(method) + ')</span>' : ''}
                    </div>
                    ${pb.description ? '<p class="wp-page-builder__desc">' + escapeHtml(pb.description) + '</p>' : ''}
                    ${pb.site ? '<a class="wp-page-builder__link" href="' + escapeHtml(pb.site) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(pb.site) + ' →</a>' : ''}
                </div>`;
            }).join('');

            parts.push(`<div class="wp-page-builders">
                <div class="wp-page-builders__heading">
                    <span class="wp-page-builders__label">${builders.length > 1 ? tr('wp_builders_pl') : tr('wp_builders_sg')}${tr('wp_builders_of') ? ' ' + tr('wp_builders_of') : ''} (${builders.length}):</span>
                </div>
                <div class="wp-page-builders__list">${items}</div>
            </div>`);
        }

        // WooCommerce
        if (wp.woocommerce && wp.woocommerce.active) {
            const woo = wp.woocommerce;
            const wooItems = [];
            if (woo.version) {
                wooItems.push(`<div class="wp-woo__row"><strong>${tr('wp_woo_version')}</strong> ${escapeHtml(woo.version)}</div>`);
            }
            const urls = woo.urls || {};
            const urlFlags = [];
            if (urls.shop) urlFlags.push(tr('wp_woo_shop'));
            if (urls.cart) urlFlags.push(tr('wp_woo_cart'));
            if (urls.checkout) urlFlags.push(tr('wp_woo_checkout'));
            if (urls.my_account) urlFlags.push(tr('wp_woo_account'));
            if (urlFlags.length) {
                wooItems.push(`<div class="wp-woo__row"><strong>${tr('wp_woo_pages')}</strong> ${urlFlags.map(escapeHtml).join(', ')}</div>`);
            }
            if (Array.isArray(woo.payment_gateways) && woo.payment_gateways.length) {
                wooItems.push(`<div class="wp-woo__row"><strong>${tr('wp_woo_pay')}</strong> ${woo.payment_gateways.map(escapeHtml).join(', ')}</div>`);
            }
            if (Array.isArray(woo.shipping_modules) && woo.shipping_modules.length) {
                wooItems.push(`<div class="wp-woo__row"><strong>${tr('wp_woo_ship')}</strong> ${woo.shipping_modules.map(escapeHtml).join(', ')}</div>`);
            }
            parts.push(`<div class="wp-woo">
                <div class="wp-woo__heading">🛒 WooCommerce</div>
                <div class="wp-woo__body">${wooItems.join('')}</div>
            </div>`);
        }

        // Plugins
        if (Array.isArray(wp.plugins) && wp.plugins.length > 0) {
            const pluginList = wp.plugins.map((p) => `
                <div class="wp-plugin">
                    <span class="wp-plugin__name">${escapeHtml(p.name)}${
                        p.version ? ' <span class="wp-plugin__version">v' + escapeHtml(p.version) + '</span>' : ''
                    }</span>
                    ${p.site ? '<a class="wp-plugin__link" href="' + escapeHtml(p.site) + '" target="_blank" rel="noopener noreferrer">↗</a>' : ''}
                </div>
            `).join('');
            parts.push(`<div class="wp-plugins"><h4 class="wp-plugins__title">${tr('wp_plugins')} (${wp.plugins.length}):</h4><div class="wp-plugins__list">${pluginList}</div></div>`);
        }

        if (wp.note) {
            parts.push('<p class="wp-note">' + escapeHtml(wp.note) + '</p>');
        }

        // Admin panel (login) — below the plugin info message
        if (wp.login_url) {
            const li = wp.login_url;
            if (li.is_hidden) {
                parts.push(`<div class="wp-login wp-login--hidden">
                    <span class="wp-login__label">${tr('wp_admin')}</span>
                    <span class="wp-login__badge wp-login__badge--hidden">${tr('wp_badge_hidden')}</span>
                    <div class="wp-login__note">${escapeHtml(li.note || tr('wp_login_default_note'))}</div>
                </div>`);
            } else if (li.url) {
                const isCustom = li.is_custom;
                const badgeClass = isCustom ? 'wp-login__badge--custom' : '';
                const badgeText = isCustom ? tr('wp_badge_custom') : tr('wp_badge_std');
                const blockClass = isCustom ? 'wp-login--custom' : '';
                parts.push(`<div class="wp-login ${blockClass}">
                    <span class="wp-login__label">${tr('wp_admin')}</span>
                    <a class="wp-login__url" href="${escapeHtml(li.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(li.url)}</a>
                    <span class="wp-login__badge ${badgeClass}">${escapeHtml(badgeText)}</span>
                    ${li.path && li.path !== li.url ? `<span class="wp-login__note">${tr('wp_path')} <code>${escapeHtml(li.path)}</code></span>` : ''}
                    ${li.note ? `<div class="wp-login__note">${escapeHtml(li.note)}</div>` : ''}
                </div>`);
            }
        }

        return parts.join('');
    };

    const renderJoomla = (j) => {
        if (!j) return '';
        const parts = [];

        // Core version
        if (j.version) {
            const sourceLabels = {
                generator: tr('src_joomla_generator'),
                manifest: tr('src_joomla_manifest'),
                language: tr('src_joomla_language'),
            };
            const sourceHtml = sourceLabels[j.version_source]
                ? ` <span class="wp-version__source">(${sourceLabels[j.version_source]})</span>`
                : '';
            parts.push(`<div class="wp-version">
                <span class="wp-version__label">${tr('joomla_version')}</span>
                <span class="wp-version__value">${escapeHtml(j.version)}</span>${sourceHtml}
                ${j.version_note ? `<div class="wp-version__note">${escapeHtml(j.version_note)}</div>` : ''}
            </div>`);
        } else if (j.template || (Array.isArray(j.extensions) && j.extensions.length)) {
            parts.push(`<div class="wp-version wp-version--hidden">
                <span class="wp-version__label">${tr('joomla_version')}</span>
                <span class="wp-version__value">${tr('hidden_value')}</span>
            </div>`);
        }

        // Active template
        if (j.template) {
            const t = j.template;
            parts.push(`<div class="wp-theme">
                <div class="wp-theme__heading">
                    <span class="wp-theme__label">${tr('joomla_template')}</span>
                    <span class="wp-theme__name">${escapeHtml(t.name || t.slug || '—')}${
                        t.version ? ' <span class="wp-theme__version">v' + escapeHtml(t.version) + '</span>' : ''
                    }</span>
                </div>
                ${t.author ? '<div class="wp-theme__author">' + tr('wp_author') + ' ' + escapeHtml(t.author) + '</div>' : ''}
                ${t.description ? '<p class="wp-theme__desc">' + escapeHtml(t.description) + '</p>' : ''}
                <div class="wp-theme__slug">Slug: <code>${escapeHtml(t.slug || '')}</code></div>
            </div>`);
        }

        // Extensions (components, modules, plugins)
        if (Array.isArray(j.extensions) && j.extensions.length > 0) {
            const extList = j.extensions.map((e) => `
                <div class="wp-plugin">
                    <span class="wp-plugin__name">${escapeHtml(e.name)}${
                        e.version ? ' <span class="wp-plugin__version">v' + escapeHtml(e.version) + '</span>' : ''
                    }</span>
                </div>
            `).join('');
            parts.push(`<div class="wp-plugins"><h4 class="wp-plugins__title">${tr('joomla_ext')} (${j.extensions.length}):</h4><div class="wp-plugins__list">${extList}</div></div>`);
        }

        if (j.note) {
            parts.push('<p class="wp-note">' + escapeHtml(j.note) + '</p>');
        }

        // Admin panel
        if (j.admin_url) {
            const ad = j.admin_url;
            if (ad.is_hidden) {
                parts.push(`<div class="wp-login wp-login--hidden">
                    <span class="wp-login__label">${tr('wp_admin')}</span>
                    <span class="wp-login__badge wp-login__badge--hidden">${tr('wp_badge_hidden')}</span>
                    <div class="wp-login__note">${escapeHtml(ad.note || '')}</div>
                </div>`);
            } else if (ad.url) {
                parts.push(`<div class="wp-login">
                    <span class="wp-login__label">${tr('wp_admin')}</span>
                    <a class="wp-login__url" href="${escapeHtml(ad.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(ad.url)}</a>
                    <span class="wp-login__badge">${tr('wp_badge_std')}</span>
                    ${ad.note ? `<div class="wp-login__note">${escapeHtml(ad.note)}</div>` : ''}
                </div>`);
            }
        }

        return parts.join('');
    };

    const renderDrupal = (d) => {
        if (!d) return '';
        const parts = [];

        // Core version
        if (d.version) {
            const sourceLabels = {
                changelog: tr('src_drupal_changelog'),
                'meta-generator': tr('src_drupal_generator'),
                'header-x-generator': tr('src_drupal_header'),
            };
            const sourceHtml = sourceLabels[d.version_source]
                ? ` <span class="wp-version__source">(${sourceLabels[d.version_source]})</span>`
                : '';
            parts.push(`<div class="wp-version">
                <span class="wp-version__label">${tr('drupal_version')}</span>
                <span class="wp-version__value">${escapeHtml(d.version)}</span>${sourceHtml}
                ${d.version_note ? `<div class="wp-version__note">${escapeHtml(d.version_note)}</div>` : ''}
            </div>`);
        } else if (d.theme || (Array.isArray(d.modules) && d.modules.length)) {
            parts.push(`<div class="wp-version wp-version--hidden">
                <span class="wp-version__label">${tr('drupal_version')}</span>
                <span class="wp-version__value">${tr('hidden_value')}</span>
            </div>`);
        }

        // Active theme
        if (d.theme) {
            const t = d.theme;
            parts.push(`<div class="wp-theme">
                <div class="wp-theme__heading">
                    <span class="wp-theme__label">${tr('wp_theme')}</span>
                    <span class="wp-theme__name">${escapeHtml(t.name || t.slug || '—')}${
                        t.version ? ' <span class="wp-theme__version">v' + escapeHtml(t.version) + '</span>' : ''
                    }</span>
                </div>
                <div class="wp-theme__slug">Slug: <code>${escapeHtml(t.slug || '')}</code></div>
            </div>`);
        }

        // Modules
        if (Array.isArray(d.modules) && d.modules.length > 0) {
            const modList = d.modules.map((mm) => `
                <div class="wp-plugin">
                    <span class="wp-plugin__name">${escapeHtml(mm.name)}</span>
                </div>
            `).join('');
            parts.push(`<div class="wp-plugins"><h4 class="wp-plugins__title">${tr('drupal_modules')} (${d.modules.length}):</h4><div class="wp-plugins__list">${modList}</div></div>`);
        }

        if (d.note) {
            parts.push('<p class="wp-note">' + escapeHtml(d.note) + '</p>');
        }

        // Login
        if (d.login_url) {
            const li = d.login_url;
            if (li.is_hidden) {
                parts.push(`<div class="wp-login wp-login--hidden">
                    <span class="wp-login__label">${tr('wp_admin')}</span>
                    <span class="wp-login__badge wp-login__badge--hidden">${tr('wp_badge_hidden')}</span>
                    <div class="wp-login__note">${escapeHtml(li.note || '')}</div>
                </div>`);
            } else if (li.url) {
                parts.push(`<div class="wp-login">
                    <span class="wp-login__label">${tr('wp_admin')}</span>
                    <a class="wp-login__url" href="${escapeHtml(li.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(li.url)}</a>
                    <span class="wp-login__badge">${tr('wp_badge_std')}</span>
                    ${li.note ? `<div class="wp-login__note">${escapeHtml(li.note)}</div>` : ''}
                </div>`);
            }
        }

        return parts.join('');
    };

    const renderSiteInfo = (site) => {
        const data = {};
        if (site.title) data[tr('site_title')] = site.title;
        if (site.description) data[tr('site_desc')] = site.description;
        if (site.generator) data[tr('site_gen')] = site.generator;
        return renderDefinitions(data);
    };

    /* ------------------------- Card helpers ------------------------- */
    const findCard = (key) => resultsContent.querySelector(`[data-card="${key}"]`);

    const addCard = (key, opts) => {
        if (findCard(key)) return findCard(key);
        const card = document.createElement('section');
        card.className = 'card' + (opts.full ? ' card--full' : '');
        card.setAttribute('data-card', key);
        card.innerHTML = `
            <header class="card__header">
                <span class="card__icon" aria-hidden="true">${opts.icon}</span>
                <h3 class="card__title">${escapeHtml(opts.title)}</h3>
                <span class="card__count">${opts.count || ''}</span>
            </header>
            <div class="card__body">${opts.body || ''}</div>
        `;
        resultsContent.appendChild(card);
        return card;
    };

    const updateCard = (key, { icon, title, count, body, full }) => {
        const card = findCard(key);
        if (!card) {
            addCard(key, { icon, title, count, body, full });
            return;
        }
        if (typeof count !== 'undefined') {
            const c = card.querySelector('.card__count');
            if (c) c.textContent = count;
        }
        if (typeof body !== 'undefined') {
            const b = card.querySelector('.card__body');
            if (b) b.innerHTML = body;
        }
    };

    /* ------------------------- Section renderers -------------------- */
    const cardMeta = {
        location:   { icon: '🌍', title: tr('card_location') },
        hosting:    { icon: '🏢', title: tr('card_hosting') },
        whois:      { icon: '📋', title: tr('card_whois') },
        cms:        { icon: '⚙️', title: tr('card_cms'), full: true },
        frameworks: { icon: '🧩', title: tr('card_frameworks') },
        server:     { icon: '🖥️', title: tr('card_server'), full: true },
        pagespeed:  { icon: '⚡', title: tr('card_pagespeed'), full: true },
    };

    const renderServer = (data) => {
        if (!data) return '<p class="empty">' + escapeHtml(tr('empty_info')) + '</p>';
        const parts = [];
        const rows = [];

        // 1. web server
        const unknownLabel = tr('srv_unknown');
        const name = (data.name && data.name !== unknownLabel) ? data.name : (data.raw || unknownLabel);
        let serverLabel = data.version ? escapeHtml(name) + ' / ' + escapeHtml(data.version) : escapeHtml(name);
        if (data.server_modules && typeof data.server_modules === 'object') {
            const mods = Object.entries(data.server_modules).map(([k, v]) => escapeHtml(k) + (v ? '/' + escapeHtml(v) : '')).join(', ');
            if (mods) serverLabel += ' <em>(' + mods + ')</em>';
        }
        rows.push('<dt class="defs__term">' + tr('srv_web') + '</dt><dd class="defs__def">' + serverLabel + '</dd>');

        // 1b. protocol (real stack fact: HTTP/1.1 vs HTTP/2)
        if (data.http_version) {
            rows.push('<dt class="defs__term">' + tr('srv_proto') + '</dt><dd class="defs__def">' + escapeHtml(data.http_version) + '</dd>');
        }

        // 2. Node.js
        if (data.node_present) {
            const v = data.node_version ? 'v' + escapeHtml(data.node_version) + (data.node_source ? ' <em>(' + escapeHtml(data.node_source) + ')</em>' : '') : tr('srv_present_hidden');
            rows.push('<dt class="defs__term">Node.js</dt><dd class="defs__def">' + v + '</dd>');
        } else {
            rows.push('<dt class="defs__term">Node.js</dt><dd class="defs__def"><span class="empty" style="padding:0;font-style:normal">' + tr('srv_not_found') + '</span></dd>');
        }

        // 3. PHP
        if (data.php_version) {
            rows.push('<dt class="defs__term">' + tr('srv_php') + '</dt><dd class="defs__def"><code>PHP/' + escapeHtml(data.php_version) + '</code> <em>(' + escapeHtml(data.php_version_source || 'X-Powered-By') + ')</em></dd>');
        } else if (data.php_present) {
            rows.push('<dt class="defs__term">' + tr('srv_php') + '</dt><dd class="defs__def">' + tr('srv_present_hidden') + (data.php_source ? ' <em>(' + escapeHtml(data.php_source) + ')</em>' : '') + '</dd>');
        } else if (data.powered_by && /php/i.test(data.powered_by)) {
            rows.push('<dt class="defs__term">' + tr('srv_php') + '</dt><dd class="defs__def">' + tr('srv_present_hidden') + '</dd>');
        } else {
            rows.push('<dt class="defs__term">' + tr('srv_php') + '</dt><dd class="defs__def"><span class="empty" style="padding:0;font-style:normal">' + tr('srv_not_found') + '</span></dd>');
        }

        // 4. Python
        if (data.python_present) {
            const v = data.python_version ? 'v' + escapeHtml(data.python_version) + (data.python_source ? ' <em>(' + escapeHtml(data.python_source) + ')</em>' : '') : tr('srv_present_hidden');
            rows.push('<dt class="defs__term">' + tr('srv_python') + '</dt><dd class="defs__def">' + v + '</dd>');
        } else {
            rows.push('<dt class="defs__term">' + tr('srv_python') + '</dt><dd class="defs__def"><span class="empty" style="padding:0;font-style:normal">' + tr('srv_not_found') + '</span></dd>');
        }

        // 5. CDN
        if (data.cdn_provider) {
            rows.push('<dt class="defs__term">' + tr('srv_cdn') + '</dt><dd class="defs__def">' + escapeHtml(data.cdn_provider) + (data.cdn_detection ? ' <em>(' + escapeHtml(data.cdn_detection) + ')</em>' : '') + '</dd>');
        } else {
            rows.push('<dt class="defs__term">' + tr('srv_cdn') + '</dt><dd class="defs__def"><span class="empty" style="padding:0;font-style:normal">' + tr('srv_not_found') + '</span></dd>');
        }

        // 6. Database
        if (data.dbms) {
            const dbVer = data.db_version ? ' v' + escapeHtml(data.db_version) : '';
            const dbSrc = data.db_source ? ' <em>(' + escapeHtml(data.db_source) + ')</em>' : '';
            rows.push('<dt class="defs__term">' + tr('srv_db') + '</dt><dd class="defs__def">' + escapeHtml(data.dbms) + dbVer + dbSrc + '</dd>');
        } else {
            rows.push('<dt class="defs__term">' + tr('srv_db') + '</dt><dd class="defs__def"><span class="empty" style="padding:0;font-style:normal">' + tr('srv_not_found') + '</span></dd>');
        }

        parts.push('<dl class="defs">' + rows.join('') + '</dl>');

        // Proxy/backend evidence when Server is hidden or behind a CDN.
        if (data.via) {
            parts.push('<div class="server-note">Via: ' + escapeHtml(data.via) + '</div>');
        }
        if (data.x_server) {
            parts.push('<div class="server-note">' + escapeHtml(data.x_server) + '</div>');
        }

        if (data.note) {
            parts.push('<div class="server-note">' + escapeHtml(data.note) + '</div>');
        }
        if (data.db_note && data.db_note !== data.note) {
            parts.push('<div class="server-note">' + escapeHtml(data.db_note) + '</div>');
        }

        return parts.join('');
    };

    const renderCms = (items) => {
        if (!items || items.length === 0) return '<p class="empty">' + escapeHtml(tr('empty_none')) + '</p>';
        return `<div class="tech-list">${items.map(item => {
            const confidence = (item.confidence || 'medium').toLowerCase();
            const tagHtml = `<span class="tech-item__tag tech-item__tag--${confidence}">${escapeHtml(confidence)}</span>`;
            let wpHtml = '';
            if (item.wordpress) {
                wpHtml = '<div class="wp-inline">' + renderWordPress(item.wordpress) + '</div>';
            }
            let joomlaHtml = '';
            if (item.joomla) {
                joomlaHtml = '<div class="wp-inline">' + renderJoomla(item.joomla) + '</div>';
            }
            let drupalHtml = '';
            if (item.drupal) {
                drupalHtml = '<div class="wp-inline">' + renderDrupal(item.drupal) + '</div>';
            }
            return `
                <div class="tech-item">
                    <div class="tech-item__head">
                        <span class="tech-item__name">${escapeHtml(item.name)}</span>
                        ${tagHtml}
                    </div>
                    ${item.description ? `<p class="tech-item__desc">${escapeHtml(item.description)}</p>` : ''}
                    ${item.site ? `<a class="tech-item__link" href="${escapeHtml(item.site)}" target="_blank" rel="noopener noreferrer">${escapeHtml(item.site)} →</a>` : ''}
                    ${wpHtml}
                    ${joomlaHtml}
                    ${drupalHtml}
                </div>
            `;
        }).join('')}</div>`;
    };

    const renderPagespeed = (data) => {
        if (!data) return '<p class="empty">' + escapeHtml(tr('empty_info')) + '</p>';
        if (data.error && !data.mobile && !data.desktop) {
            return `<p class="empty">${escapeHtml(data.error)}</p>`
                + (data.tested_url ? `<div class="server-note">${escapeHtml(data.tested_url)}</div>` : '');
        }
        const scoreClass = (v) => {
            if (v === null || v === undefined) return 'psi-score--na';
            if (v >= 90) return 'psi-score--good';
            if (v >= 50) return 'psi-score--avg';
            return 'psi-score--bad';
        };
        const renderPanel = (title, d) => {
            if (!d) return '';
            if (d.error) {
                return `<div class="psi-panel"><h4 class="psi-panel__title">${escapeHtml(title)}</h4>`
                    + `<p class="empty">${escapeHtml(d.error)}</p></div>`;
            }
            const panelScores = [
                [tr('psi_perf'), d.performance],
                [tr('psi_acc'), d.accessibility],
                [tr('psi_pract'), d.best_practices],
                [tr('psi_seo'), d.seo],
            ];
            const panelScoresHtml = `<div class="psi-scores">${panelScores.map(([label, v]) => `
                <div class="psi-score ${scoreClass(v)}">
                    <span class="psi-score__value">${(v === null || v === undefined) ? '—' : v}</span>
                    <span class="psi-score__label">${escapeHtml(label)}</span>
                </div>`).join('')}</div>`;
            const panelMetrics = d.metrics || {};
            const panelRows = Object.entries(metricLabels).map(([key, label]) => {
                const m = panelMetrics[key];
                if (!m) return '';
                const val = m.display || (m.value !== null && m.value !== undefined ? String(m.value) : '—');
                return `<dt class="defs__term">${escapeHtml(key)}</dt><dd class="defs__def">${escapeHtml(val)} <em>(${escapeHtml(label)})</em></dd>`;
            }).join('');
            const panelField = d.field_category
                ? `<dl class="defs"><dt class="defs__term">${tr('psi_field')}</dt><dd class="defs__def">${escapeHtml(d.field_category)}</dd></dl>`
                : '';
            return `<div class="psi-panel"><h4 class="psi-panel__title">${escapeHtml(title)}</h4>`
                + panelScoresHtml
                + (panelRows ? `<dl class="defs psi-metrics">${panelRows}</dl>` : '')
                + panelField + `</div>`;
        };
        const metricLabels = {
            FCP: 'First Contentful Paint',
            LCP: 'Largest Contentful Paint',
            TBT: 'Total Blocking Time',
            CLS: 'Cumulative Layout Shift',
            SI: 'Speed Index',
            TTI: 'Time to Interactive',
        };
        const strategyNote = `<div class="server-note">Lighthouse · ${escapeHtml(data.tested_url || '')}</div>`
            + (data.key_fallback ? '<div class="server-note">' + escapeHtml(tr('psi_fallback')) + '</div>' : '');
        return `<div class="psi-cols">${renderPanel(tr('psi_mobile'), data.mobile)}${renderPanel(tr('psi_desktop'), data.desktop)}</div>`
            + strategyNote;
    };

    const renderSection = (name, data) => {
        const meta = cardMeta[name];
        if (!meta) return;

        if (name === 'cms') {
            const count = Array.isArray(data) ? data.length : 0;
            updateCard(name, { ...meta, count: count, body: renderCms(data) });
            return;
        }
        if (name === 'frameworks') {
            updateCard(name, { ...meta, count: data.length, body: renderTags(data) });
            return;
        }
        if (name === 'server') {
            // Row count is dynamic (base 6 + protocol/Via when present)
            const body = renderServer(data);
            const rowCount = (body.match(/defs__term/g) || []).length || 6;
            updateCard('server', { ...meta, count: rowCount, body: body });
            return;
        }
        if (name === 'pagespeed') {
            const body = renderPagespeed(data);
            const hasError = !!(data && (data.error || (data.mobile && data.mobile.error) || (data.desktop && data.desktop.error)));
            updateCard('pagespeed', { ...meta, count: hasError ? '!' : 'mobile + desktop', body: body });
            return;
        }
        // location, hosting, whois are key-value definitions
        updateCard(name, { ...meta, count: Object.keys(data || {}).length, body: renderDefinitions(data) });
    };

    /* ------------------------- EventSource -------------------------- */
    const closeStream = () => {
        if (eventSource) {
            try { eventSource.close(); } catch (e) { /* noop */ }
            eventSource = null;
        }
        if (psiSource) {
            try { psiSource.close(); } catch (e) { /* noop */ }
            psiSource = null;
        }
    };

    const startStream = (url, force = false) => {
        closeStream();

        if (typeof EventSource === 'undefined') {
            showError(tr('err_eventsource'));
            setLoading(false);
            return;
        }

        // Reset results state
        lastResult = {
            input: url,
            domain: '',
            url: '',
            ip: null,
            checked_at: null,
            sections: {},
        };
        fromCache = false;
        hideCachedBadge();
        resultsContent.innerHTML = '';
        resultsDomain.textContent = tr('analyzing');
        resultsTitle.textContent = '';
        resultsIp.textContent = '…';
        resultsDate.textContent = '…';
        if (pdfBtn) pdfBtn.disabled = true;
        if (progressBlock) progressBlock.hidden = false;
        resetProgress();
        setStepState('meta', 'active');
        results.hidden = false;
        hideError();

        const params = 'url=' + encodeURIComponent(url)
            + '&lang=' + encodeURIComponent(LANG)
            + (force ? '&force=1' : '')
            + '&csrf_token=' + encodeURIComponent(csrfField ? csrfField.value : '')
            + '&hp=' + encodeURIComponent(honeypotField ? honeypotField.value : '')
            + '&js=' + encodeURIComponent(jsTokenField ? jsTokenField.value : '')
            + '&ts=' + encodeURIComponent(formLoadedAtField ? formLoadedAtField.value : '');
        const es = new EventSource(API_URL + '?' + params + '&skip=pagespeed');
        eventSource = es;
        // PageSpeed is a separate parallel stream: Lighthouse takes 10–120s,
        // and must not delay the fast blocks of the main stream.
        const psi = new EventSource(API_URL + '?' + params + '&only=pagespeed');
        psiSource = psi;

        let sectionsRendered = 0;
        let cachedAt = null;
        let serverErrorShown = false;
        let pendingMain = true;
        let pendingPsi = true;

        const finishIfDone = () => {
            if (!pendingMain && !pendingPsi) {
                setLoading(false);
            }
        };
        const closePsi = () => {
            if (psiSource) {
                try { psiSource.close(); } catch (e) { /* noop */ }
                psiSource = null;
            }
        };

        const onMessage = (eventName, tag) => (e) => {
            let payload = null;
            try { payload = JSON.parse(e.data); } catch (err) { payload = null; }

            switch (eventName) {
                case 'cached':
                    fromCache = true;
                    if (payload && payload.cached_at) {
                        cachedAt = payload.cached_at;
                    }
                    break;

                case 'meta':
                    markStepDone('meta');
                    markActiveStep('location');
                    if (payload) {
                        lastResult.domain = payload.domain || lastResult.domain;
                        lastResult.url = payload.url || lastResult.url;
                        lastResult.ip = payload.ip || null;
                        lastResult.checked_at = payload.checked_at || lastResult.checked_at;
                        resultsDomain.textContent = lastResult.domain;
                        resultsTitle.textContent = lastResult.url;
                        resultsIp.textContent = lastResult.ip || '—';
                        resultsDate.textContent = formatDateTime(lastResult.checked_at);
                    }
                    break;

                case 'location':
                case 'hosting':
                case 'whois':
                case 'cms':
                case 'frameworks':
                case 'server':
                case 'pagespeed':
                    sectionsRendered++;
                    markStepDone(eventName);
                    const order = ['meta', 'location', 'hosting', 'whois', 'cms', 'frameworks', 'server', 'pagespeed'];
                    const nextIdx = order.indexOf(eventName) + 1;
                    if (nextIdx < order.length) {
                        markActiveStep(order[nextIdx]);
                    }
                    if (payload !== null) {
                        lastResult.sections[eventName] = payload;
                        renderSection(eventName, payload);
                    }
                    break;

                case 'complete':
                    if (tag === 'psi') {
                        // Don't overwrite the main result — only merge PageSpeed in.
                        if (payload && payload.sections && payload.sections.pagespeed && lastResult && lastResult.sections) {
                            lastResult.sections.pagespeed = payload.sections.pagespeed;
                        }
                        markStepDone('pagespeed');
                        pendingPsi = false;
                        closePsi();
                        finishIfDone();
                    } else {
                        if (payload && payload.sections) {
                            // Preserve PageSpeed if it already arrived via the parallel stream.
                            const keepPsi = lastResult && lastResult.sections ? lastResult.sections.pagespeed : undefined;
                            lastResult = payload;
                            if (keepPsi !== undefined && lastResult.sections && !lastResult.sections.pagespeed) {
                                lastResult.sections.pagespeed = keepPsi;
                            }
                        } else if (payload && payload.data) {
                            lastResult = payload.data;
                        }
                        ['meta', 'location', 'hosting', 'whois', 'cms', 'frameworks', 'server'].forEach(markStepDone);
                        if (pdfBtn) pdfBtn.disabled = false;
                        if (fromCache) {
                            showCachedBadge(cachedAt || (payload && payload.checked_at) || null);
                        } else {
                            hideCachedBadge();
                        }
                        pendingMain = false;
                        try { es.close(); } catch (e) { /* noop */ }
                        eventSource = null;
                        finishIfDone();
                    }
                    break;

                case 'error':
                    if (tag === 'psi') {
                        // A PageSpeed error doesn't fail the whole analysis — show it in the card.
                        const errData = { error: (payload && payload.error) || tr('err_psi_generic'), tested_url: (lastResult && lastResult.url) || lastUrl || '' };
                        if (lastResult && lastResult.sections) {
                            lastResult.sections.pagespeed = errData;
                        }
                        renderSection('pagespeed', errData);
                        markStepDone('pagespeed');
                        pendingPsi = false;
                        closePsi();
                        finishIfDone();
                    } else {
                        serverErrorShown = true;
                        ['meta', 'location', 'hosting', 'whois', 'cms', 'frameworks', 'server', 'pagespeed'].forEach(markStepDone);
                        pendingMain = false;
                        pendingPsi = false;
                        closePsi();
                        try { es.close(); } catch (e) { /* noop */ }
                        eventSource = null;
                        setLoading(false);
                        showError((payload && payload.error) || tr('err_analysis'));
                    }
                    break;
            }
        };

        // register handlers for each event
        ['cached', 'meta', 'location', 'hosting', 'whois', 'cms', 'frameworks', 'server', 'complete', 'error'].forEach((name) => {
            es.addEventListener(name, onMessage(name, 'main'));
        });
        ['cached', 'pagespeed', 'complete', 'error'].forEach((name) => {
            psi.addEventListener(name, onMessage(name, 'psi'));
        });

        es.onerror = () => {
            if (es.readyState === EventSource.CLOSED && pendingMain) {
                if (!serverErrorShown && lastResult && (!lastResult.sections || Object.keys(lastResult.sections).length === 0)) {
                    showError(tr('err_conn_lost'));
                }
                pendingMain = false;
                try { es.close(); } catch (e) { /* noop */ }
                eventSource = null;
                finishIfDone();
            }
        };

        psi.onerror = () => {
            if (psi.readyState === EventSource.CLOSED && pendingPsi) {
                if (!lastResult.sections || !lastResult.sections.pagespeed) {
                    const errData = { error: tr('err_psi_failed'), tested_url: (lastResult && lastResult.url) || lastUrl || '' };
                    lastResult.sections.pagespeed = errData;
                    renderSection('pagespeed', errData);
                }
                markStepDone('pagespeed');
                pendingPsi = false;
                closePsi();
                finishIfDone();
            }
        };
    };

    /* ------------------------- Submit handler ----------------------- */
    form.addEventListener('submit', async (e) => {
        e.preventDefault();

        const validation = validateUrl(input.value);
        if (!validation.ok) {
            input.classList.add('form__input--invalid');
            showError(validation.msg);
            input.focus();
            return;
        }

        input.classList.remove('form__input--invalid');
        lastUrl = validation.value;
        setLoading(true);
        hideError();
        startStream(validation.value, false);
    });

    /* ------------------------- Refresh button ----------------------- */
    if (refreshBtn) {
        refreshBtn.addEventListener('click', () => {
            if (!lastUrl) {
                // If no analysis ran yet, just repeat the form submit
                if (typeof form.requestSubmit === 'function') {
                    form.requestSubmit();
                } else {
                    form.dispatchEvent(new Event('submit', { cancelable: true }));
                }
                return;
            }
            // Force refresh with the current URL, ignoring cache
            const url = input.value && input.value.trim() ? input.value.trim() : lastUrl;
            const validation = validateUrl(url);
            if (!validation.ok) {
                showError(validation.msg);
                return;
            }
            lastUrl = validation.value;
            input.value = validation.value;
            setLoading(true);
            hideError();
            startStream(validation.value, true);
        });
    }

    input.addEventListener('input', () => {
        input.classList.remove('form__input--invalid');
        hideError();
        syncLangLink();
    });

    /* ------------------------- Example chips ------------------------ */
    document.querySelectorAll('.form__example').forEach((chip) => {
        chip.addEventListener('click', () => {
            input.value = chip.dataset.example || '';
            input.focus();
        });
    });

    /* ------------------------- PDF export --------------------------- */
    const waitForJsPdf = () => new Promise((resolve) => {
        if (window.jspdf && window.jspdf.jsPDF) {
            resolve(window.jspdf.jsPDF);
            return;
        }
        let attempts = 0;
        const interval = setInterval(() => {
            attempts++;
            if (window.jspdf && window.jspdf.jsPDF) {
                clearInterval(interval);
                resolve(window.jspdf.jsPDF);
            } else if (attempts > 40) {
                clearInterval(interval);
                resolve(null);
            }
        }, 100);
    });

    const FONT_BASE = APP_BASE + '/assets/fonts';
    const FONT_REGULAR = 'PTSans-Regular.ttf';
    const FONT_BOLD = 'PTSans-Bold.ttf';
    const FONT_FAMILY = 'PTSans';
    const fontCache = { regular: null, bold: null };

    const arrayBufferToBase64 = (buffer) => {
        let binary = '';
        const bytes = new Uint8Array(buffer);
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
            binary += String.fromCharCode.apply(
                null,
                bytes.subarray(i, i + chunkSize),
            );
        }
        return btoa(binary);
    };

    const loadFontBase64 = async (filename, cacheKey) => {
        if (fontCache[cacheKey]) return fontCache[cacheKey];
        const res = await fetch(`${FONT_BASE}/${filename}`);
        if (!res.ok) throw new Error(tr('pdf_font_err') + ': ' + filename);
        const buffer = await res.arrayBuffer();
        const base64 = arrayBufferToBase64(buffer);
        fontCache[cacheKey] = base64;
        return base64;
    };

    const loadPdfFonts = async () => {
        const [regular, bold] = await Promise.all([
            loadFontBase64(FONT_REGULAR, 'regular'),
            loadFontBase64(FONT_BOLD, 'bold'),
        ]);
        return { regular, bold };
    };

    const buildPdf = async () => {
        if (!lastResult) {
            alert(tr('pdf_no_result'));
            return;
        }

        const JsPDF = await waitForJsPdf();
        if (!JsPDF) {
            alert(tr('pdf_no_lib'));
            return;
        }

        let fonts;
        try {
            fonts = await loadPdfFonts();
        } catch (err) {
            console.error(err);
            alert(tr('pdf_no_fonts'));
            return;
        }

        const doc = new JsPDF({ unit: 'pt', format: 'a4' });
        doc.addFileToVFS('PTSans-Regular.ttf', fonts.regular);
        doc.addFont('PTSans-Regular.ttf', FONT_FAMILY, 'normal');
        doc.addFileToVFS('PTSans-Bold.ttf', fonts.bold);
        doc.addFont('PTSans-Bold.ttf', FONT_FAMILY, 'bold');

        const pageWidth = doc.internal.pageSize.getWidth();
        const pageHeight = doc.internal.pageSize.getHeight();
        const margin = 40;
        const maxWidth = pageWidth - margin * 2;
        let y = margin;

        const checkPageBreak = (needed = 20) => {
            if (y + needed > pageHeight - margin) {
                doc.addPage();
                y = margin;
            }
        };

        const setText = (size, style, color) => {
            doc.setFontSize(size);
            doc.setFont(FONT_FAMILY, style);
            const [r, g, b] = color || [31, 17, 71];
            doc.setTextColor(r, g, b);
        };

        const writeWrapped = (text, size = 10, style = 'normal', color = [31, 17, 71]) => {
            setText(size, style, color);
            const lines = doc.splitTextToSize(String(text), maxWidth);
            lines.forEach((line) => {
                checkPageBreak(size * 1.4);
                doc.text(line, margin, y);
                y += size * 1.35;
            });
        };

        const writePair = (label, value) => {
            setText(10, 'normal', [91, 87, 120]);
            const labelWidth = 130;
            const labelLines = doc.splitTextToSize(label, labelWidth);
            labelLines.forEach((line) => {
                checkPageBreak(15);
                doc.text(line, margin, y);
                y += 14;
            });

            setText(10, 'normal', [31, 17, 71]);
            const valueLines = doc.splitTextToSize(String(value), maxWidth - labelWidth - 10);
            const startY = y - labelLines.length * 14;
            valueLines.forEach((line, idx) => {
                checkPageBreak(14);
                doc.text(line, margin + labelWidth + 10, startY + idx * 14);
            });
            y = Math.max(y, startY + valueLines.length * 14) + 4;
        };

        /* ----- Header ----- */
        doc.setFillColor(109, 40, 217);
        doc.rect(0, 0, pageWidth, 70, 'F');
        setText(20, 'bold', [255, 255, 255]);
        doc.text('MP Site Detect', margin, 32);
        setText(11, 'normal', [255, 255, 255]);
        doc.text(tr('pdf_report'), margin, 52);

        y = 100;
        writeWrapped(lastResult.domain, 18, 'bold', [31, 17, 71]);
        writeWrapped(`URL: ${lastResult.url}`, 10, 'normal', [91, 87, 120]);
        writeWrapped(`${tr('pdf_ip')} ${lastResult.ip || '—'}`, 10, 'normal', [91, 87, 120]);
        writeWrapped(`${tr('pdf_date')} ${formatDateTime(lastResult.checked_at)}`, 10, 'normal', [91, 87, 120]);
        y += 8;

        /* ----- Section helper ----- */
        const renderSection = (title, items, isList = false) => {
            if (!items) return;
            if (isList && items.length === 0) return;
            if (!isList && Object.keys(items).length === 0) return;

            checkPageBreak(40);
            doc.setDrawColor(229, 225, 245);
            doc.line(margin, y, pageWidth - margin, y);
            y += 16;
            writeWrapped(title, 13, 'bold', [109, 40, 217]);
            y += 4;

            if (isList) {
                items.forEach((item) => {
                    checkPageBreak(30);
                    setText(11, 'bold', [31, 17, 71]);
                    doc.text(`• ${item.name}`, margin, y);
                    y += 16;
                    if (item.description) {
                        writeWrapped(item.description, 9, 'normal', [91, 87, 120]);
                    }
                    if (item.category) {
                        writeWrapped(`${tr('pdf_category')} ${item.category}`, 9, 'normal', [139, 136, 163]);
                    }
                    if (item.confidence) {
                        writeWrapped(`${tr('pdf_confidence')} ${item.confidence}`, 9, 'normal', [139, 136, 163]);
                    }
                    y += 6;
                });
            } else {
                Object.entries(items).forEach(([k, v]) => {
                    writePair(k, v);
                });
                y += 6;
            }
        };

        const sections = lastResult.sections || {};
        renderSection(tr('card_location'), sections.location);
        renderSection(tr('card_hosting'), sections.hosting);
        renderSection(tr('card_whois'), sections.whois);
        // CMS — if WordPress is present, its details are already inside the cms item
        if (sections.cms) {
            checkPageBreak(40);
            doc.setDrawColor(229, 225, 245);
            doc.line(margin, y, pageWidth - margin, y);
            y += 16;
            writeWrapped(tr('card_cms'), 13, 'bold', [109, 40, 217]);
            y += 4;
            sections.cms.forEach((item) => {
                checkPageBreak(30);
                setText(11, 'bold', [31, 17, 71]);
                doc.text(`• ${item.name} (${item.confidence || 'medium'})`, margin, y);
                y += 16;
                if (item.description) writeWrapped(item.description, 9, 'normal', [91, 87, 120]);
                if (item.wordpress) {
                    const wp = item.wordpress;
                    if (wp.version) writeWrapped(`${tr('pdf_version')} ${wp.version}`, 9, 'normal', [31, 17, 71]);
                    else if (wp.version_min) writeWrapped(`${tr('pdf_version')} ≥ ${wp.version_min} ${tr('pdf_version_hidden')}`, 9, 'normal', [31, 17, 71]);
                    if (wp.theme) writeWrapped(`${tr('pdf_theme')} ${wp.theme.name || wp.theme.slug || '—'}${wp.theme.version ? ' v' + wp.theme.version : ''}`, 9, 'normal', [91, 87, 120]);
                    if (wp.parent_theme) writeWrapped(`${tr('pdf_parent')} ${wp.parent_theme.name || wp.parent_theme.slug}${wp.parent_theme.version ? ' v' + wp.parent_theme.version : ''}`, 9, 'normal', [91, 87, 120]);
                    if (Array.isArray(wp.page_builders) && wp.page_builders.length) writeWrapped(`${tr('pdf_builders')} ${wp.page_builders.map(pb=>pb.name).join(', ')}`, 9, 'normal', [91, 87, 120]);
                    if (wp.woocommerce && wp.woocommerce.active) writeWrapped(`${tr('pdf_woo')}${wp.woocommerce.version ? ' v'+wp.woocommerce.version : ''}`, 9, 'normal', [91, 87, 120]);
                    if (Array.isArray(wp.plugins) && wp.plugins.length) {
                        writeWrapped(`${tr('pdf_plugins')} (${wp.plugins.length}): ${wp.plugins.map(p=>p.name + (p.version ? ' v'+p.version : '')).join(', ')}`, 9, 'normal', [91, 87, 120]);
                    }
                    if (wp.note) writeWrapped(wp.note, 8, 'normal', [139, 136, 163]);
                    if (wp.login_url) {
                        if (wp.login_url.is_hidden) writeWrapped(tr('pdf_admin_hidden') + ' — ' + (wp.login_url.note || ''), 9, 'normal', [139, 136, 163]);
                        else if (wp.login_url.url) writeWrapped(`${tr('pdf_admin')} ${wp.login_url.url}${wp.login_url.is_custom ? ' ' + tr('pdf_admin_custom') : ' ' + tr('pdf_admin_std')}`, 9, 'normal', [91, 87, 120]);
                    }
                }
                if (item.joomla) {
                    const j = item.joomla;
                    if (j.version) writeWrapped(`${tr('pdf_version_joomla')} ${j.version}`, 9, 'normal', [31, 17, 71]);
                    if (j.template) writeWrapped(`${tr('pdf_template')} ${j.template.name || j.template.slug || '—'}${j.template.version ? ' v' + j.template.version : ''}`, 9, 'normal', [91, 87, 120]);
                    if (Array.isArray(j.extensions) && j.extensions.length) {
                        writeWrapped(`${tr('pdf_ext')} (${j.extensions.length}): ${j.extensions.map(e=>e.name + (e.version ? ' v'+e.version : '')).join(', ')}`, 9, 'normal', [91, 87, 120]);
                    }
                    if (j.admin_url) {
                        if (j.admin_url.is_hidden) writeWrapped(tr('pdf_admin_hidden'), 9, 'normal', [139, 136, 163]);
                        else if (j.admin_url.url) writeWrapped(`${tr('pdf_admin')} ${j.admin_url.url} ${tr('pdf_admin_std')}`, 9, 'normal', [91, 87, 120]);
                    }
                }
                if (item.drupal) {
                    const dd = item.drupal;
                    if (dd.version) writeWrapped(`${tr('pdf_version_drupal')} ${dd.version}`, 9, 'normal', [31, 17, 71]);
                    if (dd.theme) writeWrapped(`${tr('pdf_theme')} ${dd.theme.name || dd.theme.slug || '—'}${dd.theme.version ? ' v' + dd.theme.version : ''}`, 9, 'normal', [91, 87, 120]);
                    if (Array.isArray(dd.modules) && dd.modules.length) {
                        writeWrapped(`${tr('pdf_modules')} (${dd.modules.length}): ${dd.modules.map(mm=>mm.name).join(', ')}`, 9, 'normal', [91, 87, 120]);
                    }
                    if (dd.login_url) {
                        if (dd.login_url.is_hidden) writeWrapped(tr('pdf_login_hidden'), 9, 'normal', [139, 136, 163]);
                        else if (dd.login_url.url) writeWrapped(`${tr('pdf_login')} ${dd.login_url.url} ${tr('pdf_admin_std')}`, 9, 'normal', [91, 87, 120]);
                    }
                }
                y += 4;
            });
            y += 6;
        }
        renderSection(tr('card_frameworks'), sections.frameworks, true);

        // Web server — single full-width section (6 rows)
        if (sections.server) {
            const s = sections.server;
            checkPageBreak(40);
            doc.setDrawColor(229, 225, 245);
            doc.line(margin, y, pageWidth - margin, y);
            y += 16;
            writeWrapped(tr('card_server'), 13, 'bold', [109, 40, 217]);
            y += 4;
            writeWrapped(`${tr('pdf_web')} ${(s.name || tr('srv_unknown'))}${s.version ? ' / ' + s.version : ''}`, 10, 'bold', [31, 17, 71]);
            if (s.server_modules && typeof s.server_modules === 'object') {
                const mods = Object.entries(s.server_modules).map(([k, v]) => k + (v ? '/' + v : '')).join(', ');
                if (mods) writeWrapped(`${tr('pdf_modules_list')} ${mods}`, 9, 'normal', [31, 17, 71]);
            }
            if (s.http_version) {
                writeWrapped(`${tr('pdf_protocol')} ${s.http_version}`, 9, 'normal', [31, 17, 71]);
            }
            if (s.node_present) {
                writeWrapped(`${tr('pdf_nodejs')} ${s.node_version ? 'v' + s.node_version + (s.node_source ? ' ('+s.node_source+')' : '') : tr('srv_present_hidden')}`, 9, 'normal', [31, 17, 71]);
            } else {
                writeWrapped(tr('pdf_nodejs') + ' ' + tr('srv_not_found'), 9, 'normal', [139, 136, 163]);
            }
            if (s.php_version) {
                writeWrapped(`${tr('srv_php')}: PHP/${s.php_version}${s.php_version_source ? ' ('+s.php_version_source+')' : ''}`, 9, 'normal', [31, 17, 71]);
            } else if (s.php_present) {
                writeWrapped(`${tr('srv_php')}: ${tr('srv_present_hidden')}${s.php_source ? ' ('+s.php_source+')' : ''}`, 9, 'normal', [31, 17, 71]);
            } else {
                writeWrapped(tr('srv_php') + ': ' + tr('srv_not_found'), 9, 'normal', [139, 136, 163]);
            }
            if (s.python_present) {
                writeWrapped(`${tr('srv_python')}: ${s.python_version ? 'v' + s.python_version + (s.python_source ? ' ('+s.python_source+')' : '') : tr('srv_present_hidden')}`, 9, 'normal', [31, 17, 71]);
            } else {
                writeWrapped(tr('srv_python') + ': ' + tr('srv_not_found'), 9, 'normal', [139, 136, 163]);
            }
            writeWrapped(`${tr('pdf_cdn')} ${s.cdn_provider || tr('pdf_cdn_none')}${s.cdn_detection ? ' ('+s.cdn_detection+')' : ''}`, 9, 'normal', [s.cdn_provider ? 31 : 139, s.cdn_provider ? 17 : 136, s.cdn_provider ? 71 : 163]);
            if (s.dbms) {
                writeWrapped(`${tr('pdf_db')} ${s.dbms}${s.db_version ? ' v'+s.db_version : ''}${s.db_source ? ' ('+s.db_source+')' : ''}`, 9, 'normal', [31, 17, 71]);
            } else {
                writeWrapped(tr('pdf_db') + ': ' + tr('srv_not_found'), 9, 'normal', [139, 136, 163]);
            }
            if (s.note) writeWrapped(s.note, 9, 'italic', [139, 136, 163]);
            if (s.via) writeWrapped('Via: ' + s.via, 9, 'italic', [139, 136, 163]);
            if (s.x_server) writeWrapped(s.x_server, 9, 'italic', [139, 136, 163]);
            if (s.db_note && s.db_note !== s.note) writeWrapped(s.db_note, 9, 'italic', [139, 136, 163]);
            y += 6;
        }

        // PageSpeed Insights (Lighthouse mobile + desktop) — PSI output only
        if (sections.pagespeed) {
            const p = sections.pagespeed;
            checkPageBreak(40);
            doc.setDrawColor(229, 225, 245);
            doc.line(margin, y, pageWidth - margin, y);
            y += 16;
            writeWrapped(tr('card_pagespeed'), 13, 'bold', [109, 40, 217]);
            y += 4;
            if (p.error && !p.mobile && !p.desktop) {
                writeWrapped(tr('pdf_error') + ' ' + p.error, 10, 'normal', [139, 136, 163]);
                if (p.tested_url) writeWrapped(p.tested_url, 9, 'normal', [139, 136, 163]);
            } else {
                [['Mobile', p.mobile], ['Desktop', p.desktop]].forEach(([label, s]) => {
                    if (!s) return;
                    if (s.error) {
                        writeWrapped(`${label} ${tr('pdf_error_suffix')} ${s.error}`, 10, 'normal', [139, 136, 163]);
                        return;
                    }
                    const scoreLine = ['performance', 'accessibility', 'best_practices', 'seo']
                        .map((k) => `${k}: ${s[k] ?? '—'}`).join(' · ');
                    writeWrapped(`${tr('pdf_scores')} (${label}): ${scoreLine}`, 10, 'bold', [31, 17, 71]);
                    if (s.metrics) {
                        Object.entries({ FCP: 'First Contentful Paint', LCP: 'Largest Contentful Paint', TBT: 'Total Blocking Time', CLS: 'Cumulative Layout Shift', SI: 'Speed Index', TTI: 'Time to Interactive' }).forEach(([k, lb]) => {
                            const m = s.metrics[k];
                            if (m) writeWrapped(`${label} ${k} (${lb}): ${m.display || m.value || '—'}`, 9, 'normal', [31, 17, 71]);
                        });
                    }
                    if (s.field_category) writeWrapped(`${label} ${tr('pdf_field_data')}: ${s.field_category}`, 9, 'normal', [91, 87, 120]);
                });
                if (p.tested_url) writeWrapped(p.tested_url, 9, 'normal', [139, 136, 163]);
            }
            y += 6;
        }

        // Backward compatibility with old caches — in case a separate wordpress section exists
        if (sections.wordpress && !sections.cms?.some(c=>c.wordpress)) {
            const wp = sections.wordpress;
            checkPageBreak(40);
            doc.setDrawColor(229, 225, 245);
            doc.line(margin, y, pageWidth - margin, y);
            y += 16;
            writeWrapped(tr('pdf_wp_old'), 13, 'bold', [109, 40, 217]);
            y += 4;

            if (wp.version) {
                checkPageBreak(16);
                writeWrapped(`${tr('pdf_version')} ${wp.version}`, 11, 'bold', [31, 17, 71]);
                y += 2;
            } else if (wp.version_min) {
                checkPageBreak(16);
                writeWrapped(`${tr('pdf_version')} ≥ ${wp.version_min} ${tr('pdf_version_hidden')}`, 11, 'bold', [31, 17, 71]);
                writeWrapped(wp.version_note || tr('pdf_version_approx_note'), 9, 'normal', [139, 136, 163]);
                y += 2;
            } else if (wp.theme || wp.parent_theme || (Array.isArray(wp.page_builders) && wp.page_builders.length) || (Array.isArray(wp.plugins) && wp.plugins.length)) {
                checkPageBreak(16);
                writeWrapped(tr('pdf_version_hidden_full'), 10, 'normal', [139, 136, 163]);
                y += 2;
            }

            if (wp.theme) {
                const t = wp.theme;
                checkPageBreak(60);
                writeWrapped(`${tr('pdf_theme')} ${t.name || t.slug || '—'}` + (t.version ? ` (v${t.version})` : ''), 12, 'bold', [31, 17, 71]);
                if (t.slug) writeWrapped(`Slug: ${t.slug}`, 9, 'normal', [139, 136, 163]);
                if (t.author) writeWrapped(`${tr('wp_author')} ${t.author}`, 9, 'normal', [91, 87, 120]);
                if (t.homepage) writeWrapped(`${tr('pdf_homepage')} ${t.homepage}`, 9, 'normal', [91, 87, 120]);
                y += 4;
            }

            if (wp.parent_theme) {
                const p = wp.parent_theme;
                checkPageBreak(40);
                writeWrapped(`${tr('pdf_parent')} ${p.name || p.slug || '—'}` + (p.version ? ` (v${p.version})` : ''), 11, 'bold', [31, 17, 71]);
                if (p.slug) writeWrapped(`Slug: ${p.slug}`, 9, 'normal', [139, 136, 163]);
                if (p.author) writeWrapped(`${tr('wp_author')} ${p.author}`, 9, 'normal', [91, 87, 120]);
                y += 4;
            }

            if (Array.isArray(wp.page_builders) && wp.page_builders.length) {
                const methodLabels = { body_class: tr('method_body_class'), plugin: tr('method_plugin'), html: tr('method_html') };
                const label = wp.page_builders.length > 1
                    ? `${tr('wp_builders_pl')} ${tr('wp_builders_of')} (${wp.page_builders.length}):`
                    : tr('wp_builders_sg') + (tr('wp_builders_of') ? ' ' + tr('wp_builders_of') : '') + ':';
                checkPageBreak(28);
                writeWrapped(label, 11, 'bold', [31, 17, 71]);
                wp.page_builders.forEach((pb) => {
                    const method = methodLabels[pb.detection] || pb.detection || '';
                    checkPageBreak(20);
                    setText(10, 'bold', [31, 17, 71]);
                    doc.text(`• ${pb.name}${method ? ' (' + method + ')' : ''}`, margin + 8, y);
                    y += 14;
                    if (pb.description) {
                        writeWrapped(pb.description, 9, 'normal', [91, 87, 120]);
                    }
                });
                y += 4;
            } else if (wp.page_builder) {
                // Backward compatibility with the old cache format
                const pb = wp.page_builder;
                const methodLabels = { body_class: tr('method_body_class'), plugin: tr('method_plugin'), html: tr('method_html') };
                const method = methodLabels[pb.detection] || pb.detection || '';
                checkPageBreak(28);
                writeWrapped(`${tr('wp_builders_sg')}${tr('wp_builders_of') ? ' ' + tr('wp_builders_of') : ''}: ${pb.name}${method ? ' (' + method + ')' : ''}`, 11, 'bold', [31, 17, 71]);
                if (pb.description) {
                    writeWrapped(pb.description, 9, 'normal', [91, 87, 120]);
                }
                y += 4;
            }

            if (wp.woocommerce && wp.woocommerce.active) {
                const woo = wp.woocommerce;
                checkPageBreak(40);
                writeWrapped(tr('pdf_woo') + (woo.version ? ` (v${woo.version})` : ''), 11, 'bold', [31, 17, 71]);
                if (Array.isArray(woo.payment_gateways) && woo.payment_gateways.length) {
                    writeWrapped(`${tr('pdf_payment')} ${woo.payment_gateways.join(', ')}`, 9, 'normal', [91, 87, 120]);
                }
                if (Array.isArray(woo.shipping_modules) && woo.shipping_modules.length) {
                    writeWrapped(`${tr('pdf_shipping')} ${woo.shipping_modules.join(', ')}`, 9, 'normal', [91, 87, 120]);
                }
                const urls = woo.urls || {};
                const urlLabels = [];
                if (urls.shop) urlLabels.push(tr('wp_woo_shop'));
                if (urls.cart) urlLabels.push(tr('wp_woo_cart'));
                if (urls.checkout) urlLabels.push(tr('wp_woo_checkout'));
                if (urls.my_account) urlLabels.push(tr('wp_woo_account'));
                if (urlLabels.length) {
                    writeWrapped(tr('pdf_pages') + ' ' + urlLabels.join(', '), 9, 'normal', [91, 87, 120]);
                }
                y += 4;
            }

            if (Array.isArray(wp.plugins) && wp.plugins.length > 0) {
                checkPageBreak(30);
                writeWrapped(`${tr('wp_plugins')} (${wp.plugins.length}):`, 11, 'bold', [31, 17, 71]);
                wp.plugins.forEach((p) => {
                    checkPageBreak(16);
                    setText(10, 'normal', [31, 17, 71]);
                    doc.text(`• ${p.name}${p.version ? ' (v' + p.version + ')' : ''}`, margin + 8, y);
                    y += 14;
                });
                y += 4;
            }

            if (wp.note) {
                writeWrapped(wp.note, 9, 'normal', [139, 136, 163]);
            }

            if (wp.login_url) {
                const li = wp.login_url;
                checkPageBreak(24);
                if (li.is_hidden) {
                    writeWrapped(tr('pdf_admin_hidden'), 11, 'bold', [31, 17, 71]);
                    writeWrapped(li.note || tr('wp_login_default_note'), 9, 'normal', [139, 136, 163]);
                } else if (li.url) {
                    const label = li.is_custom ? tr('pdf_admin_custom_label') : tr('pdf_admin') + ' ';
                    writeWrapped(label + li.url, 10, 'bold', [31, 17, 71]);
                    if (li.note) writeWrapped(li.note, 9, 'normal', [139, 136, 163]);
                }
                y += 4;
            }
        }

        /* ----- Footer on every page ----- */
        const totalPages = doc.internal.getNumberOfPages();
        for (let i = 1; i <= totalPages; i++) {
            doc.setPage(i);
            setText(8, 'normal', [139, 136, 163]);
            doc.text(`MP Site Detect — ${tr('pdf_page')} ${i} ${tr('pdf_of')} ${totalPages}`, margin, pageHeight - 16);
            doc.text(`${tr('pdf_generated')} ${formatDateTime(new Date().toISOString())}`, pageWidth - margin, pageHeight - 16, { align: 'right' });
        }

        const safeDomain = (lastResult.domain || 'site').replace(/[^a-z0-9.-]/gi, '_');
        const fileName = `mp-site-detect_${safeDomain}_${Date.now()}.pdf`;
        doc.save(fileName);
    };

    if (pdfBtn) {
        pdfBtn.addEventListener('click', () => {
            if (!lastResult || !lastResult.sections || Object.keys(lastResult.sections).length === 0) {
                alert(tr('pdf_wait'));
                return;
            }
            pdfBtn.disabled = true;
            const span = pdfBtn.querySelector('span');
            const originalText = span ? span.textContent : tr('pdf');
            if (span) span.textContent = tr('pdf_generating');
            buildPdf()
                .catch((err) => {
                    console.error(err);
                    alert(tr('pdf_create_err') + err.message);
                })
                .finally(() => {
                    pdfBtn.disabled = false;
                    if (span) span.textContent = originalText;
                });
        });
    }

    /* ------------------------- Footer year -------------------------- */
    const yearEl = document.getElementById('year');
    if (yearEl) yearEl.textContent = new Date().getFullYear();
})();
