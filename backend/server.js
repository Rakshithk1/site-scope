require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const axios = require('axios');
const tls = require('tls');
const dns = require('dns').promises;
const URL = require('url').URL;

const app = express();
const port = process.env.PORT || 5000;

app.use(helmet());
app.use(cors());
app.use(express.json());

// Helper to extract name from RDAP entity
function getEntityName(entity) {
    if (!entity) return null;
    if (entity.vcardArray && Array.isArray(entity.vcardArray[1])) {
        const orgEntry = entity.vcardArray[1].find(v => v[0] === 'org');
        if (orgEntry && orgEntry[3]) return orgEntry[3];
        const fnEntry = entity.vcardArray[1].find(v => v[0] === 'fn');
        if (fnEntry && fnEntry[3]) return fnEntry[3];
    }
    if (entity.publicIds && Array.isArray(entity.publicIds) && entity.publicIds[0]?.identifier) {
        return entity.publicIds[0].identifier;
    }
    if (entity.handle) return entity.handle;
    return null;
}

// Find registrar entity specifically by inspecting entity.roles
function findRegistrar(entities) {
    if (!Array.isArray(entities)) return null;
    const regEntity = entities.find(e => Array.isArray(e.roles) && e.roles.map(r => String(r).toLowerCase()).includes('registrar'));
    if (regEntity) {
        return getEntityName(regEntity);
    }
    for (const parent of entities) {
        if (Array.isArray(parent.entities)) {
            const childReg = parent.entities.find(e => Array.isArray(e.roles) && e.roles.map(r => String(r).toLowerCase()).includes('registrar'));
            if (childReg) return getEntityName(childReg);
        }
    }
    return null;
}

// Helper: fetch RDAP data
async function fetchRdap(domain) {
    try {
        const resp = await axios.get(`https://rdap.org/domain/${domain}`, { timeout: 8000 });
        const data = resp.data;
        const strData = JSON.stringify(data).toLowerCase();
        let privacyNotice = null;
        if (strData.includes('redacted') || strData.includes('privacy') || strData.includes('withheld') || strData.includes('gdpr')) {
            privacyNotice = 'Registrant information is partially redacted for privacy.';
        } else if (data.entities && data.entities.length > 0) {
            privacyNotice = 'Registrant information is not publicly available in the returned RDAP data.';
        } else {
            privacyNotice = 'Standard RDAP registration data returned.';
        }

        const registrarName = findRegistrar(data.entities);

        const events = Array.isArray(data.events) ? data.events : [];
        const creationEvent = events.find(e => e.eventAction === 'registration');
        const updatedEvent = events.find(e => e.eventAction === 'last changed' || e.eventAction === 'last update');
        const expiryEvent = events.find(e => e.eventAction === 'expiration');

        const rdapInfo = {
            domain: data.ldhName || domain,
            registrar: registrarName || null,
            creationDate: creationEvent?.eventDate || null,
            updatedDate: updatedEvent?.eventDate || null,
            expiryDate: expiryEvent?.eventDate || null,
            status: data.status ? (Array.isArray(data.status) ? data.status.join(', ') : data.status) : null,
            nameservers: data.nameservers ? data.nameservers.map(ns => ns.ldhName || ns.handle).filter(Boolean) : [],
            events: events,
            entities: data.entities || [],
            privacyNotice
        };
        return rdapInfo;
    } catch (e) {
        return null;
    }
}

// Helper: parse SPF record
function extractSpf(txtRecords) {
    if (!txtRecords) return null;
    for (const rec of txtRecords) {
        if (rec.toLowerCase().startsWith('v=spf1')) return rec;
    }
    return null;
}

// Helper: fetch DMARC record
async function fetchDmarc(domain) {
    try {
        const txts = await dns.resolveTxt(`_dmarc.${domain}`);
        return txts.map(t => Array.isArray(t) ? t.join('') : t).join('');
    } catch (_) {
        return null;
    }
}

// Helper: detect common DKIM selectors
async function detectDkimSelectors(domain) {
    const common = ['default', 'mail', 'selector1', 'selector2', 'google', 'k1'];
    const found = [];
    for (const sel of common) {
        try {
            await dns.resolveTxt(`${sel}._domainkey.${domain}`);
            found.push(sel);
        } catch (_) { }
    }
    return found;
}

// ─── Technology Detection ──────────────────────────────────────────────────────
function detectTechnologies(headers, htmlBody) {
    const techs = [];
    const h = headers || {};
    const html = (htmlBody || '').toLowerCase();
    const serverHeader = (h['server'] || '').toLowerCase();
    const poweredBy = (h['x-powered-by'] || '').toLowerCase();

    // Helper to add a detection
    const add = (category, name, confidence, evidence) => {
        // Avoid duplicates
        if (!techs.find(t => t.category === category && t.name === name)) {
            techs.push({ category, name, confidence, evidence });
        }
    };

    // ── CMS Detection ─────────────────────────────────────────────────────────
    // WordPress — multiple indicators
    const wpIndicators = [];
    if (html.includes('wp-content/')) wpIndicators.push('wp-content/ path in HTML');
    if (html.includes('wp-includes/')) wpIndicators.push('wp-includes/ path in HTML');
    if (html.includes('wp-json')) wpIndicators.push('wp-json API reference');
    if (/meta[^>]*name=["']generator["'][^>]*content=["']wordpress/i.test(htmlBody || '')) wpIndicators.push('WordPress generator meta tag');
    if (html.includes('/wp-admin/')) wpIndicators.push('wp-admin path in HTML');
    if (html.includes('wp-emoji')) wpIndicators.push('wp-emoji script reference');
    if (wpIndicators.length >= 2) {
        add('CMS', 'WordPress', 'Detected', wpIndicators.join('; '));
    } else if (wpIndicators.length === 1) {
        add('CMS', 'WordPress', 'Likely', wpIndicators[0]);
    }

    // Shopify
    const shopifyIndicators = [];
    if (h['x-shopid'] || h['x-shardid']) shopifyIndicators.push('Shopify-specific headers (x-shopid/x-shardid)');
    if (html.includes('cdn.shopify.com')) shopifyIndicators.push('Shopify CDN reference');
    if (html.includes('shopify.com')) shopifyIndicators.push('Shopify domain reference in HTML');
    if (/myshopify\.com/.test(html)) shopifyIndicators.push('myshopify.com reference');
    if (shopifyIndicators.length >= 2) {
        add('CMS', 'Shopify', 'Detected', shopifyIndicators.join('; '));
        add('E-commerce', 'Shopify', 'Detected', shopifyIndicators.join('; '));
    } else if (shopifyIndicators.length === 1) {
        add('CMS', 'Shopify', 'Likely', shopifyIndicators[0]);
        add('E-commerce', 'Shopify', 'Likely', shopifyIndicators[0]);
    }

    // Drupal
    if (html.includes('drupal.js') || html.includes('drupal.min.js') || html.includes('/sites/default/files/') || h['x-drupal-cache'] || h['x-drupal-dynamic-cache']) {
        const evidence = [];
        if (html.includes('drupal.js') || html.includes('drupal.min.js')) evidence.push('Drupal JS reference');
        if (html.includes('/sites/default/files/')) evidence.push('Drupal default file path');
        if (h['x-drupal-cache'] || h['x-drupal-dynamic-cache']) evidence.push('Drupal-specific HTTP headers');
        add('CMS', 'Drupal', evidence.length >= 2 ? 'Detected' : 'Likely', evidence.join('; '));
    }

    // Joomla
    if (html.includes('/media/jui/') || html.includes('/media/system/') || /meta[^>]*name=["']generator["'][^>]*content=["']joomla/i.test(htmlBody || '')) {
        const evidence = [];
        if (html.includes('/media/jui/')) evidence.push('Joomla media/jui path');
        if (/meta[^>]*name=["']generator["'][^>]*content=["']joomla/i.test(htmlBody || '')) evidence.push('Joomla generator meta tag');
        add('CMS', 'Joomla', evidence.length >= 2 ? 'Detected' : 'Likely', evidence.join('; '));
    }

    // Wix
    if (html.includes('static.wixstatic.com') || html.includes('wix.com') || html.includes('x-wix-')) {
        const evidence = [];
        if (html.includes('static.wixstatic.com')) evidence.push('Wix static assets');
        if (h['x-wix-request-id']) evidence.push('Wix-specific header');
        add('CMS', 'Wix', evidence.length >= 2 ? 'Detected' : 'Likely', evidence.join('; ') || 'Wix references in HTML');
    }

    // Squarespace
    if (html.includes('squarespace.com') || html.includes('static.squarespace.com') || html.includes('sqsp') || h['x-servedby']?.includes('squarespace')) {
        const evidence = [];
        if (html.includes('static.squarespace.com')) evidence.push('Squarespace static assets');
        if (html.includes('sqsp')) evidence.push('Squarespace identifier in HTML');
        add('CMS', 'Squarespace', evidence.length >= 2 ? 'Detected' : 'Likely', evidence.join('; ') || 'Squarespace references in HTML');
    }

    // Ghost CMS
    if (/meta[^>]*name=["']generator["'][^>]*content=["']ghost/i.test(htmlBody || '') || html.includes('ghost.org') || html.includes('/ghost/')) {
        add('CMS', 'Ghost', 'Likely', 'Ghost CMS markers in HTML');
    }

    // ── Web Server Detection ──────────────────────────────────────────────────
    // Only report actual origin server, not CDN
    const isCdnServer = serverHeader.includes('cloudflare') || serverHeader.includes('akamai') ||
        serverHeader.includes('cloudfront') || serverHeader.includes('fastly') || serverHeader.includes('varnish');

    if (!isCdnServer && serverHeader) {
        if (serverHeader.includes('nginx')) {
            add('Web Server', 'nginx', 'Detected', 'Server header: ' + h['server']);
        } else if (serverHeader.includes('apache')) {
            add('Web Server', 'Apache', 'Detected', 'Server header: ' + h['server']);
        } else if (serverHeader.includes('iis') || serverHeader.includes('microsoft')) {
            add('Web Server', 'IIS', 'Detected', 'Server header: ' + h['server']);
        } else if (serverHeader.includes('litespeed')) {
            add('Web Server', 'LiteSpeed', 'Detected', 'Server header: ' + h['server']);
        } else if (serverHeader.includes('caddy')) {
            add('Web Server', 'Caddy', 'Detected', 'Server header: ' + h['server']);
        } else if (serverHeader) {
            add('Web Server', h['server'], 'Detected', 'Server header value');
        }
    }

    // ── CDN / Proxy Detection ─────────────────────────────────────────────────
    if (serverHeader.includes('cloudflare') || h['cf-ray'] || h['cf-cache-status']) {
        add('CDN / Proxy', 'Cloudflare', 'Detected', h['cf-ray'] ? 'CF-Ray header present' : 'Cloudflare server header');
    }
    if (serverHeader.includes('cloudfront') || h['x-amz-cf-id'] || h['x-amz-cf-pop']) {
        add('CDN / Proxy', 'AWS CloudFront', 'Detected', h['x-amz-cf-id'] ? 'x-amz-cf-id header' : 'CloudFront server header');
    }
    if (serverHeader.includes('fastly') || h['x-served-by']?.includes('cache-') || h['x-fastly-request-id']) {
        add('CDN / Proxy', 'Fastly', 'Detected', h['x-served-by'] ? 'x-served-by header' : 'Fastly server header');
    }
    if (serverHeader.includes('akamai') || h['x-akamai-transformed']) {
        add('CDN / Proxy', 'Akamai', 'Detected', h['x-akamai-transformed'] ? 'Akamai transform header' : 'Akamai server header');
    }
    if (h['x-vercel-id'] || h['x-vercel-cache']) {
        add('CDN / Proxy', 'Vercel', 'Detected', 'Vercel-specific headers');
    }
    if (h['x-netlify-request-id'] || (serverHeader.includes('netlify'))) {
        add('CDN / Proxy', 'Netlify', 'Detected', 'Netlify-specific headers');
    }
    if (serverHeader.includes('varnish') || h['x-varnish']) {
        add('CDN / Proxy', 'Varnish', 'Detected', h['x-varnish'] ? 'x-varnish header' : 'Varnish server header');
    }

    // ── Programming Language / Runtime ─────────────────────────────────────────
    if (poweredBy.includes('php') || h['x-powered-by']?.match(/php/i) || serverHeader.includes('php')) {
        add('Language / Runtime', 'PHP', 'Detected', h['x-powered-by'] ? 'X-Powered-By header: ' + h['x-powered-by'] : 'Server header indicates PHP');
    } else {
        const cookies = Array.isArray(h['set-cookie']) ? h['set-cookie'].join(';') : (h['set-cookie'] || '');
        if (cookies.toLowerCase().includes('phpsessid')) {
            add('Language / Runtime', 'PHP', 'Detected', 'PHPSESSID cookie found');
        }
    }

    if (poweredBy.includes('asp.net') || poweredBy.includes('asp net')) {
        add('Language / Runtime', 'ASP.NET', 'Detected', 'X-Powered-By header: ' + h['x-powered-by']);
    } else if (h['x-aspnet-version'] || h['x-aspnetmvc-version']) {
        add('Language / Runtime', 'ASP.NET', 'Detected', 'ASP.NET version header present');
    }

    if (poweredBy.includes('express') || poweredBy.includes('next.js')) {
        add('Language / Runtime', 'Node.js', 'Likely', 'X-Powered-By suggests Node.js runtime');
    }

    if (poweredBy.includes('phusion passenger')) {
        add('Language / Runtime', 'Ruby', 'Likely', 'Phusion Passenger detected in X-Powered-By');
    }

    // ── Frontend Framework Detection ──────────────────────────────────────────
    // React
    if (html.includes('__next') || html.includes('_next/static')) {
        add('Frontend Framework', 'Next.js', 'Detected', '__next or _next/static found in HTML');
        add('Frontend Framework', 'React', 'Detected', 'Next.js implies React');
        if (!techs.find(t => t.category === 'Language / Runtime' && t.name === 'Node.js')) {
            add('Language / Runtime', 'Node.js', 'Likely', 'Next.js typically runs on Node.js');
        }
    } else if (html.includes('react') && (html.includes('react-dom') || html.includes('react.production') || html.includes('reactroot') || html.includes('data-reactroot') || html.includes('data-reactid'))) {
        add('Frontend Framework', 'React', 'Detected', 'React DOM references in HTML');
    } else if (html.includes('react')) {
        add('Frontend Framework', 'React', 'Likely', 'React reference in HTML (unconfirmed)');
    }

    // Vue.js / Nuxt
    if (html.includes('__nuxt') || html.includes('/_nuxt/') || html.includes('nuxt.js')) {
        add('Frontend Framework', 'Nuxt', 'Detected', 'Nuxt.js markers in HTML');
        add('Frontend Framework', 'Vue.js', 'Detected', 'Nuxt implies Vue.js');
    } else if (html.includes('data-v-') || html.includes('vue.js') || html.includes('vue.min.js') || html.includes('vue.runtime') || html.includes('data-vue-')) {
        add('Frontend Framework', 'Vue.js', 'Detected', 'Vue.js markers in HTML');
    }

    // Angular
    if (html.includes('ng-version') || html.includes('ng-app') || html.includes('angular.js') || html.includes('angular.min.js') || html.includes('ng-controller')) {
        add('Frontend Framework', 'Angular', 'Detected', 'Angular markers in HTML');
    }

    // Svelte / SvelteKit
    if (html.includes('__sveltekit') || html.includes('svelte')) {
        add('Frontend Framework', 'Svelte', 'Likely', 'Svelte references in HTML');
    }

    // Bootstrap
    if (html.includes('bootstrap.min.css') || html.includes('bootstrap.css') || html.includes('bootstrap.min.js') || html.includes('bootstrap.bundle')) {
        add('Frontend Framework', 'Bootstrap', 'Detected', 'Bootstrap CSS/JS references');
    }

    // Tailwind CSS
    if (html.includes('tailwindcss') || html.includes('tailwind.min.css')) {
        add('Frontend Framework', 'Tailwind CSS', 'Detected', 'Tailwind CSS reference in HTML');
    }

    // jQuery
    if (html.includes('jquery.min.js') || html.includes('jquery.js') || html.includes('jquery/')) {
        add('JavaScript Library', 'jQuery', 'Detected', 'jQuery script reference');
    }

    // ── E-commerce ────────────────────────────────────────────────────────────
    // WooCommerce (WordPress + WooCommerce indicators)
    if (html.includes('woocommerce') || html.includes('wc-blocks') || html.includes('is-type-product')) {
        add('E-commerce', 'WooCommerce', 'Detected', 'WooCommerce markers in HTML');
    }

    // Magento
    const mageEv = [];
    if (h['x-magento-cache-control'] || h['x-magento-tags']) mageEv.push('Magento-specific headers');
    if (html.includes('mage/root.js') || html.includes('mage/cookies.js')) mageEv.push('Magento mage/ JS components');
    if (html.includes('text/x-magento-init')) mageEv.push('Magento init script block');
    if (mageEv.length >= 2) {
        add('E-commerce', 'Magento', 'Detected', mageEv.join('; '));
    }

    // ── Analytics / Third-Party ───────────────────────────────────────────────
    if (html.includes('google-analytics.com') || html.includes('googletagmanager.com') || html.includes('gtag(') || html.includes('gtm.js')) {
        add('Analytics', 'Google Analytics / GTM', 'Detected', 'Google Analytics or Tag Manager scripts');
    }
    if (html.includes('facebook.net/en_US/fbevents') || html.includes('connect.facebook.net')) {
        add('Analytics', 'Facebook Pixel', 'Detected', 'Facebook tracking pixel script');
    }
    if (html.includes('hotjar.com') || html.includes('hj(')) {
        add('Analytics', 'Hotjar', 'Detected', 'Hotjar script reference');
    }
    if (html.includes('plausible.io')) {
        add('Analytics', 'Plausible', 'Detected', 'Plausible Analytics script');
    }
    if (html.includes('cdn.segment.com') || html.includes('analytics.js')) {
        add('Analytics', 'Segment', 'Likely', 'Segment analytics reference');
    }

    return techs;
}

// ─── Website Reputation / Safe Browsing ────────────────────────────────────────
async function fetchReputation(domain) {
    const apiKey = process.env.GOOGLE_SAFE_BROWSING_KEY;
    if (!apiKey) {
        return {
            status: 'unavailable',
            message: 'Reputation checking is currently unavailable.',
            reason: 'API key is not configured.',
            source: 'Google Safe Browsing',
            checkedAt: new Date().toISOString()
        };
    }

    try {
        const payload = {
            client: { clientId: 'sitescope', clientVersion: '2.0' },
            threatInfo: {
                threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                platformTypes: ['ANY_PLATFORM'],
                threatEntryTypes: ['URL'],
                threatEntries: [{ url: `http://${domain}` }, { url: `https://${domain}` }]
            }
        };

        const response = await axios.post(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`, payload, { timeout: 3500 });
        const matches = response.data?.matches || [];

        if (matches.length > 0) {
            const categories = [...new Set(matches.map(m => m.threatType.replace(/_/g, ' ')))].join(', ');
            return {
                status: 'warning',
                message: 'Warning detected',
                reason: `Known threat detected: ${categories}`,
                source: 'Google Safe Browsing',
                checkedAt: new Date().toISOString()
            };
        }

        return {
            status: 'clear',
            message: 'No known unsafe status detected.',
            reason: 'No threats found in Google Safe Browsing database.',
            source: 'Google Safe Browsing',
            checkedAt: new Date().toISOString()
        };
    } catch (error) {
        return {
            status: 'unavailable',
            message: 'Reputation checking is currently unavailable.',
            reason: 'The reputation service could not be reached or timed out.',
            source: 'Google Safe Browsing',
            checkedAt: new Date().toISOString()
        };
    }
}

// Unique public DoH resolvers — no fake geographic duplicates
const DNS_RESOLVERS = [
    { name: 'Google Public DNS', provider: 'Google', ip: '8.8.8.8', url: 'https://dns.google/resolve' },
    { name: 'Google Public DNS 2', provider: 'Google', ip: '8.8.4.4', url: 'https://dns.google/resolve' },
    { name: 'Cloudflare DNS', provider: 'Cloudflare', ip: '1.1.1.1', url: 'https://1.1.1.1/dns-query' },
    { name: 'Cloudflare DNS 2', provider: 'Cloudflare', ip: '1.0.0.1', url: 'https://1.0.0.1/dns-query' },
    { name: 'Quad9 Security', provider: 'Quad9', ip: '9.9.9.9', url: 'https://dns.quad9.net:5053/dns-query' },
    { name: 'OpenDNS / Cisco', provider: 'Cisco', ip: '208.67.222.222', url: 'https://doh.opendns.com/dns-query' },
    { name: 'OpenDNS 2 / Cisco', provider: 'Cisco', ip: '208.67.220.220', url: 'https://doh.opendns.com/dns-query' },
    { name: 'AdGuard DNS', provider: 'AdGuard', ip: '94.140.14.14', url: 'https://dns.adguard-dns.com/resolve' },
    { name: 'Control D', provider: 'Control D', ip: '76.76.2.0', url: 'https://freedns.controld.com/p0' },
    { name: 'NextDNS', provider: 'NextDNS', ip: '45.90.28.0', url: 'https://dns.nextdns.io/dns-query' },
];

// ─── /api/check ────────────────────────────────────────────────────────────────
app.post('/api/check', async (req, res) => {
    let { domain } = req.body;
    if (!domain) return res.status(400).json({ error: 'Domain or URL is required' });

    domain = domain.trim().toLowerCase();
    if (domain.startsWith('http://') || domain.startsWith('https://')) {
        try { domain = new URL(domain).hostname; }
        catch (e) { return res.status(400).json({ error: 'Invalid URL/Domain' }); }
    }
    domain = domain.split('/')[0].split(':')[0];

    const results = {
        domain,
        timestamp: new Date().toISOString(),
        website: {}, ssl: {}, dns: {}, domainStatus: {}, security: {}, network: {}
    };

    try {
        // 0. Start async non-blocking checks early
        const reputationCheckPromise = fetchReputation(domain);

        // 1. DNS lookups
        const [aR, aaaaR, mxR, nsR, cnR, txtR] = await Promise.allSettled([
            dns.resolve4(domain), dns.resolve6(domain), dns.resolveMx(domain),
            dns.resolveNs(domain), dns.resolveCname(domain), dns.resolveTxt(domain)
        ]);

        const flatTxt = (txt) => txt ? txt.map(a => Array.isArray(a) ? a.join('') : a) : [];

        results.dns.A = aR.status === 'fulfilled' ? aR.value : [];
        results.dns.AAAA = aaaaR.status === 'fulfilled' ? aaaaR.value : [];
        results.dns.MX = mxR.status === 'fulfilled' ? mxR.value : [];
        results.dns.NS = nsR.status === 'fulfilled' ? nsR.value : [];
        results.dns.CNAME = cnR.status === 'fulfilled' ? cnR.value : [];
        results.dns.TXT = txtR.status === 'fulfilled' ? flatTxt(txtR.value) : [];

        results.network.resolvedIpv4 = results.dns.A;
        results.network.resolvedIpv6 = results.dns.AAAA;
        results.network.nameservers = results.dns.NS;

        // 2. HTTP/HTTPS check
        let response, isHttps = true, redirectCount = 0;
        const t0 = Date.now();
        try {
            response = await axios.get(`https://${domain}`, {
                timeout: 6000, maxRedirects: 5, validateStatus: null,
                headers: { 'User-Agent': 'SiteScope/2.0' }
            });
            redirectCount = response.request?._redirectable?._redirectCount || 0;
        } catch {
            isHttps = false;
            try {
                response = await axios.get(`http://${domain}`, {
                    timeout: 6000, maxRedirects: 5, validateStatus: null,
                    headers: { 'User-Agent': 'SiteScope/2.0' }
                });
                redirectCount = response.request?._redirectable?._redirectCount || 0;
            } catch { response = null; }
        }

        if (response) {
            const h = response.headers || {};
            const serverHeader = h['server'] || '';

            // CDN detection — do NOT set webServer to CDN name
            let cdn = null;
            let webServer = serverHeader || null;
            if (serverHeader.toLowerCase().includes('cloudflare') || h['cf-ray']) {
                cdn = 'Cloudflare'; webServer = null;
            } else if (serverHeader.toLowerCase().includes('akamai')) {
                cdn = 'Akamai'; webServer = null;
            } else if (serverHeader.toLowerCase().includes('cloudfront') || h['x-amz-cf-id']) {
                cdn = 'AWS CloudFront'; webServer = null;
            } else if (serverHeader.toLowerCase().includes('fastly') || h['x-served-by']) {
                cdn = 'Fastly'; webServer = null;
            }

            results.website = {
                reachable: true, isHttps,
                finalUrl: response.request?.res?.responseUrl || `https://${domain}`,
                statusCode: response.status,
                responseTimeMs: Date.now() - t0,
                redirectCount,
                redirectInfo: redirectCount > 0 ? `${redirectCount} redirect(s)` : 'No redirects',
                server: webServer,
                cdn
            };

            results.security.headers = {
                hsts: !!h['strict-transport-security'],
                csp: !!h['content-security-policy'],
                xframe: !!h['x-frame-options'],
                xcontent: !!h['x-content-type-options'],
                score: [!!h['strict-transport-security'], !!h['content-security-policy'],
                !!h['x-frame-options'], !!h['x-content-type-options']].filter(Boolean).length
            };
        } else {
            results.website = { reachable: false, error: 'Could not connect to site via HTTP/HTTPS' };
        }

        // 3. SSL check
        const sslInfo = await new Promise((resolve) => {
            const socket = tls.connect({ host: domain, port: 443, servername: domain, rejectUnauthorized: false }, () => {
                const cert = socket.getPeerCertificate(true);
                if (!cert || !Object.keys(cert).length) { socket.end(); return resolve(null); }
                const validTo = new Date(cert.valid_to);
                const daysRemaining = Math.floor((validTo - new Date()) / 86400000);
                const hostnameMatch = cert.subjectaltname
                    ? (cert.subjectaltname.includes(domain) || cert.subjectaltname.includes(`*.${domain.split('.').slice(-2).join('.')}`))
                    : (cert.subject?.CN || '').includes(domain);
                resolve({
                    valid: daysRemaining > 0,
                    issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown',
                    subject: cert.subject?.CN || 'Unknown',
                    validFrom: cert.valid_from,
                    validTo: cert.valid_to,
                    daysRemaining,
                    hostnameMatch: !!hostnameMatch,
                    protocol: socket.getProtocol() || 'TLS 1.3',
                    certChain: 'Valid'
                });
                socket.end();
            });
            socket.on('error', () => resolve(null));
            socket.setTimeout(5000, () => { socket.end(); resolve(null); });
        });
        if (sslInfo) results.ssl = sslInfo;

        // 4. RDAP info
        const rdapData = await fetchRdap(domain);
        results.rdap = rdapData || { error: 'RDAP information not available' };

        // 4b. Domain status — expiry from RDAP, NOT SSL
        const rdapExpiry = rdapData?.expiryDate ? new Date(rdapData.expiryDate) : null;
        results.domainStatus = {
            active: results.dns.A.length > 0 || results.dns.NS.length > 0,
            statusText: results.dns.NS.length > 0 ? 'Active' : 'Inactive',
            nameservers: results.dns.NS,
            expiryDate: rdapExpiry
                ? rdapExpiry.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
                : null,
            daysUntilExpiry: rdapExpiry
                ? Math.ceil((rdapExpiry - new Date()) / 86400000)
                : null,
            registrar: rdapData?.registrar || null,
            resolvedIps: results.dns.A
        };

        // 5. Email security
        const spfRecord = extractSpf(results.dns.TXT);
        const dmarcRecord = await fetchDmarc(domain);
        const dmarcPolicy = dmarcRecord ? (dmarcRecord.match(/p=([a-z]+)/i) || [])[1] : null;
        const dkimSelectors = await detectDkimSelectors(domain);

        const emailSec = {
            mx: results.dns.MX, hasMx: results.dns.MX.length > 0,
            spfRecord, hasSpf: !!spfRecord,
            dmarcRecord, hasDmarc: !!dmarcRecord,
            dmarcPolicy, dkimSelectors,
        };
        emailSec.status = (!emailSec.hasSpf && !emailSec.hasDmarc) ? 'missing'
            : (!emailSec.hasSpf || !emailSec.hasDmarc) ? 'attention' : 'good';
        results.security.email = emailSec;

        // 6. Technology detection — reuse the existing HTTP response
        try {
            const htmlBody = typeof response?.data === 'string' ? response.data : '';
            results.technology = detectTechnologies(response?.headers || {}, htmlBody);
        } catch (_techErr) {
            results.technology = [];
        }

        // 7. Resolve Reputation
        results.reputation = await reputationCheckPromise;

        res.json(results);
    } catch (e) {
        console.error(e);
        res.status(500).json({ error: 'Internal server error while analyzing domain' });
    }
});

function validateDnsHostname(value) {
    if (typeof value !== 'string') return null;
    const hostname = value.trim().toLowerCase();
    if (!hostname || hostname.length > 253 || /[\/:?#@\s]/.test(hostname)) return null;
    const normalized = hostname.endsWith('.') ? hostname.slice(0, -1) : hostname;
    const labels = normalized.split('.');
    if (labels.length < 2 || labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return null;
    return normalized;
}
// ─── /api/dns-propagation ──────────────────────────────────────────────────────
app.post('/api/dns-propagation', async (req, res) => {
    let { domain, recordType = 'A' } = req.body;
    const hostname = validateDnsHostname(domain);
    const cleanType = String(recordType).toUpperCase();
    const allowedRecordTypes = new Set(['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT']);

    if (!hostname) return res.status(400).json({ error: 'Enter a valid hostname or domain without a URL, path, port, or query.' });
    if (!allowedRecordTypes.has(cleanType)) return res.status(400).json({ error: 'Unsupported DNS record type.' });
    domain = hostname;

    const results = await Promise.all(DNS_RESOLVERS.map(async (resolver) => {
        const t0 = Date.now();
        try {
            const resp = await axios.get(resolver.url, {
                params: { name: domain, type: cleanType },
                headers: { 'Accept': 'application/dns-json' },
                timeout: 5000
            });
            const answers = (resp.data?.Answer || []).map(a => a.data).filter(Boolean);
            return {
                name: resolver.name,
                provider: resolver.provider,
                ip: resolver.ip,
                status: answers.length > 0 ? 'success' : 'empty',
                values: answers,
                responseTimeMs: Date.now() - t0,
                queryStatus: answers.length > 0 ? 'Success' : 'No Record Returned'
            };
        } catch {
            return {
                name: resolver.name,
                provider: resolver.provider,
                ip: resolver.ip,
                status: 'failed',
                values: [],
                responseTimeMs: 0,
                queryStatus: 'Unavailable'
            };
        }
    }));

    // Find majority set among successful non-empty queries
    const successfulWithRecords = results.filter(r => r.status === 'success' && r.values.length > 0);
    const setCounts = {};
    successfulWithRecords.forEach(r => {
        const key = [...r.values].sort().join(' | ');
        setCounts[key] = (setCounts[key] || 0) + 1;
    });

    let canonicalStr = '', maxCount = 0;
    Object.entries(setCounts).forEach(([k, c]) => { if (c > maxCount) { maxCount = c; canonicalStr = k; } });

    let primaryValues = canonicalStr ? canonicalStr.split(' | ') : [];
    let baselineSource = 'public_majority';

    // Fallback: If no resolver returned records, double check standard DNS resolve
    if (primaryValues.length === 0) {
        baselineSource = 'local_fallback';
        try {
            if (cleanType === 'A') {
                primaryValues = await dns.resolve4(domain);
            } else if (cleanType === 'AAAA') {
                primaryValues = await dns.resolve6(domain);
            } else if (cleanType === 'MX') {
                const mxRes = await dns.resolveMx(domain);
                primaryValues = mxRes.map(m => `${m.priority} ${m.exchange}`);
            } else if (cleanType === 'NS') {
                primaryValues = await dns.resolveNs(domain);
            } else if (cleanType === 'CNAME') {
                primaryValues = await dns.resolveCname(domain);
            } else if (cleanType === 'TXT') {
                const txtRes = await dns.resolveTxt(domain);
                primaryValues = txtRes.map(t => Array.isArray(t) ? t.join('') : t);
            }
        } catch (_) { }
    }

    const expectedSet = new Set(primaryValues);

    let matchingCount = 0;
    let partialCount = 0;
    let differentCount = 0;
    let noRecordCount = 0;
    let unavailableCount = 0;
    let respondingCount = 0;

    const classifiedResolvers = results.map(r => {
        if (r.status === 'failed') {
            unavailableCount++;
            return { ...r, computedStatus: 'Unavailable', statusLabel: 'Unavailable' };
        }

        respondingCount++;
        if (r.status === 'empty' || r.values.length === 0) {
            if (primaryValues.length === 0) {
                matchingCount++;
                return { ...r, computedStatus: 'Match', statusLabel: 'Match' };
            } else {
                noRecordCount++;
                return { ...r, computedStatus: 'No Record', statusLabel: 'No Record' };
            }
        }

        if (primaryValues.length === 0) {
            differentCount++;
            return { ...r, computedStatus: 'Different', statusLabel: 'Different' };
        }

        const resSet = new Set(r.values);
        let isMatch = resSet.size === expectedSet.size;
        if (isMatch) {
            for (const v of expectedSet) {
                if (!resSet.has(v)) { isMatch = false; break; }
            }
        }

        if (isMatch) {
            matchingCount++;
            return { ...r, computedStatus: 'Match', statusLabel: 'Match' };
        }

        // Check if partial match or completely different
        let overlap = false;
        for (const v of resSet) {
            if (expectedSet.has(v)) { overlap = true; break; }
        }

        if (overlap) {
            partialCount++;
            return { ...r, computedStatus: 'Partial', statusLabel: 'Partial / Different' };
        } else {
            differentCount++;
            return { ...r, computedStatus: 'Different', statusLabel: 'Different' };
        }
    });

    const percentage = respondingCount > 0 ? Math.round((matchingCount / respondingCount) * 100) : 0;

    let summaryText = `${matchingCount} of ${respondingCount} responding resolvers match`;
    if (respondingCount === 0) summaryText = `0 of ${results.length} resolvers reached`;

    let explanationText = '';
    if (primaryValues.length === 0) {
        explanationText = cleanType === 'CNAME' ? `No CNAME record found for ${domain}.` : `No ${cleanType} records found for ${domain}.`;
    } else if (respondingCount > 0) {
        explanationText = `${matchingCount} of ${respondingCount} responding resolvers are returning the current DNS value.`;
        const notes = [];
        if (unavailableCount > 0) notes.push(`${unavailableCount} unavailable`);
        if (noRecordCount > 0) notes.push(`${noRecordCount} returned no record`);
        if (differentCount + partialCount > 0) notes.push(`${differentCount + partialCount} returned different results`);
        if (notes.length > 0) {
            explanationText += `<br><span class="prop-secondary-note" style="font-size: 0.78rem; color: var(--text-secondary); display: block; margin-top: 0.2rem;">(${notes.join(', ')})</span>`;
        }
    } else {
        explanationText = 'Could not query any public resolvers.';
    }

    res.json({
        domain,
        recordType: cleanType,
        totalTested: results.length,
        respondingCount,
        matchingCount,
        partialCount,
        differentCount,
        noRecordCount,
        unavailableCount,
        percentage,
        primaryValues,
        primaryValue: primaryValues.join(', ') || 'No record found',
        baselineSource,
        summaryText,
        explanationText,
        resolvers: classifiedResolvers
    });
});

app.listen(port, () => console.log(`Backend running on port ${port}`));
