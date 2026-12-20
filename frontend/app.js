import { isSupabaseConfigured, supabase } from './supabase.js';

document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('check-form');
    const domainInput = document.getElementById('domain-input');
    const btn = document.getElementById('check-btn');
    const rescanBtn = document.getElementById('rescan-btn');
    const loader = document.getElementById('loader');
    const errorMsg = document.getElementById('error-message');
    const resultsSection = document.getElementById('results-section');
    const scannedDomainName = document.getElementById('scanned-domain-name');
    const scanTimestamp = document.getElementById('scan-timestamp');
    // Top navigation is hidden on landing page; will be shown after first successful analysis
    const topNav = document.querySelector('.top-nav');
    if (topNav) topNav.classList.add('hidden');

    // Holds the most recent scan result so the assessment can use it
    let lastAnalysisData = null;

    // Summary Card Indicators
    const sumWebDot = document.getElementById('sum-web-dot');
    const sumWebCode = document.getElementById('sum-web-code');
    const sumWebTime = document.getElementById('sum-web-time');

    const sumSslDot = document.getElementById('sum-ssl-dot');
    const sumSslStatusText = document.getElementById('sum-ssl-status-text');
    const sumSslDays = document.getElementById('sum-ssl-days');

    const sumDnsDot = document.getElementById('sum-dns-dot');
    const sumDnsIp = document.getElementById('sum-dns-ip');

    const sumDomainDot = document.getElementById('sum-domain-dot');
    const sumDomainStatusText = document.getElementById('sum-domain-status-text');
    const sumDomainExp = document.getElementById('sum-domain-exp');

    // Shared Detail Panel Elements
    const sharedDetailPanel = document.getElementById('shared-detail-panel');
    const detailTabsContainer = document.getElementById('detail-tabs');
    const closeDetailPanelBtn = document.getElementById('close-detail-panel');

    // Detail Panel Cells
    const detWebUrl = document.getElementById('det-web-url');
    const detWebStatus = document.getElementById('det-web-status');
    const detWebTime = document.getElementById('det-web-time');
    const detWebHttps = document.getElementById('det-web-https');
    const detWebRedirects = document.getElementById('det-web-redirects');
    const detWebServer = document.getElementById('det-web-server');

    const detSslIssuer = document.getElementById('det-ssl-issuer');
    const detSslFrom = document.getElementById('det-ssl-from');
    const detSslTo = document.getElementById('det-ssl-to');
    const detSslDays = document.getElementById('det-ssl-days');
    const detSslMatch = document.getElementById('det-ssl-match');
    const detSslProto = document.getElementById('det-ssl-proto');
    const detSslChain = document.getElementById('det-ssl-chain');

    const detDnsA = document.getElementById('det-dns-a');
    const detDnsAaaa = document.getElementById('det-dns-aaaa');
    const detDnsCname = document.getElementById('det-dns-cname');
    const detDnsMx = document.getElementById('det-dns-mx');
    const detDnsNs = document.getElementById('det-dns-ns');
    const detDnsTxt = document.getElementById('det-dns-txt');

    const detDomName = document.getElementById('det-dom-name');
    const detDomRegistrar = document.getElementById('det-dom-registrar');
    const detDomCreated = document.getElementById('det-dom-created');
    const detDomUpdated = document.getElementById('det-dom-updated');
    const detDomExpires = document.getElementById('det-dom-expires');
    const detDomStatus = document.getElementById('det-dom-status');
    const detDomNs = document.getElementById('det-dom-ns');
    const detDomPrivacy = document.getElementById('det-dom-privacy');

    // V2 DNS Propagation Checker Elements
    const propagationHostnameInput = document.getElementById('propagation-hostname');
    const recordTypeSelect = document.getElementById('record-type-select');
    const recheckPropBtn = document.getElementById('recheck-prop-btn');
    const currentDnsValue = document.getElementById('current-dns-value');
    const propMatchCount = document.getElementById('prop-match-count');
    const propPercentageBadge = document.getElementById('prop-percentage-badge');
    const propExplanation = document.getElementById('prop-explanation');
    const propProgressFill = document.getElementById('prop-progress-fill');
    const propTableBody = document.getElementById('propagation-table-body');
    const techDetailsBody = document.getElementById('tech-details-body');

    // Security & Infrastructure Lists
    const securityChecklist = document.getElementById('security-checklist');
    const hostingInfoList = document.getElementById('hosting-info-list');
    const viewEmailDnsBtn = document.getElementById('view-email-dns-btn');

    // Technology Elements
    const technologySummaryList = document.getElementById('technology-summary-list');
    const techDetailContent = document.getElementById('tech-detail-content');
    const viewTechDetailBtn = document.getElementById('view-tech-detail-btn');

    // Existing background globe: subtle fine-pointer attraction without intercepting UI input.
    const backgroundGlobe = document.querySelector('.background-network');
    const reducedMotionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    const finePointerQuery = window.matchMedia('(pointer: fine)');

    if (backgroundGlobe && !reducedMotionQuery.matches && finePointerQuery.matches) {
        const globeMotion = { currentX: 0, currentY: 0, currentRotation: 0, targetX: 0, targetY: 0, targetRotation: 0, frame: null };
        const renderGlobeMotion = () => {
            globeMotion.currentX += (globeMotion.targetX - globeMotion.currentX) * 0.075;
            globeMotion.currentY += (globeMotion.targetY - globeMotion.currentY) * 0.075;
            globeMotion.currentRotation += (globeMotion.targetRotation - globeMotion.currentRotation) * 0.075;
            backgroundGlobe.style.setProperty('--globe-motion-x', `${globeMotion.currentX.toFixed(2)}px`);
            backgroundGlobe.style.setProperty('--globe-motion-y', `${globeMotion.currentY.toFixed(2)}px`);
            backgroundGlobe.style.setProperty('--globe-motion-rotation', `${globeMotion.currentRotation.toFixed(3)}deg`);

            const distance = Math.abs(globeMotion.targetX - globeMotion.currentX) + Math.abs(globeMotion.targetY - globeMotion.currentY) + Math.abs(globeMotion.targetRotation - globeMotion.currentRotation);
            if (distance > 0.02) {
                globeMotion.frame = requestAnimationFrame(renderGlobeMotion);
            } else {
                globeMotion.currentX = globeMotion.targetX;
                globeMotion.currentY = globeMotion.targetY;
                globeMotion.currentRotation = globeMotion.targetRotation;
                backgroundGlobe.style.setProperty('--globe-motion-x', `${globeMotion.currentX}px`);
                backgroundGlobe.style.setProperty('--globe-motion-y', `${globeMotion.currentY}px`);
                backgroundGlobe.style.setProperty('--globe-motion-rotation', `${globeMotion.currentRotation}deg`);
                globeMotion.frame = null;
            }
        };
        const requestGlobeMotion = () => {
            if (globeMotion.frame === null) globeMotion.frame = requestAnimationFrame(renderGlobeMotion);
        };
        const resetGlobeMotion = () => {
            globeMotion.targetX = 0;
            globeMotion.targetY = 0;
            globeMotion.targetRotation = 0;
            requestGlobeMotion();
        };

        window.addEventListener('pointermove', event => {
            if (event.pointerType && event.pointerType !== 'mouse') return;
            const normalizedX = (event.clientX / window.innerWidth - 0.5) * 2;
            const normalizedY = (event.clientY / window.innerHeight - 0.5) * 2;
            globeMotion.targetX = normalizedX * 12;
            globeMotion.targetY = normalizedY * 8;
            globeMotion.targetRotation = normalizedX * 1.2;
            requestGlobeMotion();
        }, { passive: true });
        window.addEventListener('mouseout', event => { if (!event.relatedTarget) resetGlobeMotion(); }, { passive: true });
        window.addEventListener('blur', resetGlobeMotion, { passive: true });
    }
    const API_BASE = 'http://localhost:5000/api';
    const AUTH_RETURN_STORAGE_KEY = 'sitescope:auth-return';
    const MONITORING_CONFIG_STORAGE_KEY = 'sitescope:monitoring-config';
    let currentDomain = '';
    let monitoringConfigDomain = '';
    let currentSession = null;

    const themeToggle = document.getElementById('theme-toggle');
    let themeTransitionTimer = null;
    const applyTheme = (theme, { animate = false } = {}) => {
        const nextTheme = theme === 'dark' ? 'dark' : 'light';
        const root = document.documentElement;
        const shouldAnimate = animate && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        if (themeTransitionTimer) window.clearTimeout(themeTransitionTimer);
        root.classList.remove('theme-transitioning');
        delete root.dataset.themeTransition;
        if (shouldAnimate) void root.offsetWidth;
        root.dataset.theme = nextTheme;
        if (themeToggle) {
            const nextLabel = nextTheme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
            themeToggle.setAttribute('aria-label', nextLabel);
            themeToggle.setAttribute('title', nextLabel);
            themeToggle.setAttribute('aria-pressed', String(nextTheme === 'dark'));
        }
        if (shouldAnimate) {
            root.dataset.themeTransition = `to-${nextTheme}`;
            root.classList.add('theme-transitioning');
            themeTransitionTimer = window.setTimeout(() => {
                root.classList.remove('theme-transitioning');
                delete root.dataset.themeTransition;
            }, 560);
        }
    };

    applyTheme(document.documentElement.dataset.theme);
    if (themeToggle) {
        themeToggle.addEventListener('click', () => {
            const nextTheme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
            applyTheme(nextTheme, { animate: true });
            try { localStorage.setItem('sitescope:theme', nextTheme); } catch { /* Storage is optional. */ }
        });
    }

    function escapeHtml(value) {
        return String(value).replace(/[&<>'\"]/g, character => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
        }[character]));
    }

    async function copyTxtRecord(button) {
        const value = button.closest('.txt-record-block')?.querySelector('.txt-record-value')?.textContent;
        if (value === undefined) return;
        try { await navigator.clipboard.writeText(value); }
        catch {
            const temporary = document.createElement('textarea');
            temporary.value = value; temporary.setAttribute('readonly', '');
            temporary.style.position = 'fixed'; temporary.style.opacity = '0';
            document.body.append(temporary); temporary.select(); document.execCommand('copy'); temporary.remove();
        }
        const original = button.textContent; button.textContent = 'Copied';
        setTimeout(() => { button.textContent = original; }, 1400);
    }

    function txtRecordsMarkup(records) {
        const values = (Array.isArray(records) ? records : [records]).filter(value => value !== undefined && value !== null);
        return `<div class="txt-record-list">${values.map(value => `<div class="txt-record-block"><code class="txt-record-value">${escapeHtml(value)}</code><button type="button" class="txt-copy-btn">Copy</button></div>`).join('')}</div>`;
    }

    function renderTxtRecords(container, records) {
        container.classList.add('has-txt-records');
        container.innerHTML = txtRecordsMarkup(records);
        container.querySelectorAll('.txt-copy-btn').forEach(button => button.addEventListener('click', () => copyTxtRecord(button)));
    }

    function renderPlainDnsValue(container, value) {
        container.classList.remove('has-txt-records');
        container.textContent = value;
    }
    // Handle Form Submit
    form.addEventListener('submit', (e) => {
        e.preventDefault();
        const domain = domainInput.value.trim();
        if (!domain) return;
        runFullCheck(domain);
    });

    rescanBtn.addEventListener('click', () => {
        if (currentDomain) runFullCheck(currentDomain);
    });

    // Open Shared Detail Panel buttons
    document.querySelectorAll('.open-detail-btn').forEach(btnItem => {
        btnItem.addEventListener('click', () => {
            const targetTab = btnItem.dataset.tab;
            if (targetTab) openDetailTab(targetTab);
        });
    });

    if (viewEmailDnsBtn) {
        viewEmailDnsBtn.addEventListener('click', () => {
            openDetailTab('dns');
        });
    }

    if (viewTechDetailBtn) {
        viewTechDetailBtn.addEventListener('click', () => {
            openDetailTab('technology');
        });
    }

    // Close Detail Panel
    closeDetailPanelBtn.addEventListener('click', () => {
        sharedDetailPanel.classList.add('hidden');
    });

    // Switch Tabs in Detail Panel
    detailTabsContainer.addEventListener('click', (e) => {
        const target = e.target;
        if (target.classList.contains('detail-tab-btn')) {
            switchDetailTab(target.dataset.tab);
        }
    });

    // ----- Navigation between Overview, Security Assessment, and Monitoring -----
    const navOverview = document.getElementById('nav-overview');
    const navAssessment = document.getElementById('nav-assessment');
    const navMonitoring = document.getElementById('nav-monitoring');
    const assessmentSection = document.getElementById('assessment-section');
    const monitoringSection = document.getElementById('monitoring-section');

    const monitoringDomainDisplay = document.getElementById('monitoring-domain-display');
    const monAuthGate = document.getElementById('mon-auth-gate');
    const monAnonymousActions = document.getElementById('mon-anonymous-actions');
    const monAuthenticatedActions = document.getElementById('mon-authenticated-actions');
    const monAuthUser = document.getElementById('mon-auth-user');
    const monSaveBtn = document.getElementById('mon-save-btn');
    const monLogoutBtn = document.getElementById('mon-logout-btn');

    function updateMonitoringUI(domain) {
        if (domain) monitoringConfigDomain = domain;
        if (monitoringDomainDisplay) monitoringDomainDisplay.textContent = monitoringConfigDomain || '—';
    }

    const FREQ_LABELS = { '15': 'Every 15 min', '30': 'Every 30 min', '60': 'Every 1 hour', '360': 'Every 6 hours', '720': 'Every 12 hours', '1440': 'Every 24 hours' };
    const CHECK_NAMES = { 'check-availability': 'Website availability', 'check-ssl': 'SSL certificate expiry', 'check-domain': 'Domain expiry', 'check-dns': 'DNS changes' };

    function updateMonitoringSummary() {
        const monitoringDomain = monitoringConfigDomain || currentDomain;
        if (!monitoringDomain) return;

        const checkListEl = document.getElementById('mon-ready-checks');
        const freqEl = document.getElementById('mon-ready-freq');
        const domainEl = document.getElementById('mon-ready-domain');

        if (domainEl) domainEl.textContent = monitoringDomain;

        if (checkListEl) {
            const checks = [];
            document.querySelectorAll('.mon-check-box').forEach(box => {
                if (box.getAttribute('data-checked') === 'true') {
                    const checkId = box.closest('.mon-check-item')?.id;
                    if (checkId && CHECK_NAMES[checkId]) checks.push(`<li>${CHECK_NAMES[checkId]}</li>`);
                }
            });
            checkListEl.innerHTML = checks.length ? checks.join('') : '<li>None selected</li>';
        }

        if (freqEl) {
            const activeFreqBtn = document.querySelector('.mon-freq-btn.active');
            const frequency = activeFreqBtn ? activeFreqBtn.dataset.value : '30';
            freqEl.textContent = FREQ_LABELS[frequency] || `Every ${frequency} min`;
        }
    }

    function getMonitoringConfig() {
        const checks = {};
        document.querySelectorAll('.mon-check-box').forEach(box => {
            const checkId = box.closest('.mon-check-item')?.id;
            if (checkId) checks[checkId] = box.getAttribute('data-checked') === 'true';
        });
        return {
            domain: monitoringConfigDomain || currentDomain || '',
            checks,
            frequency: document.querySelector('.mon-freq-btn.active')?.dataset.value || '30'
        };
    }

    function restoreMonitoringConfig() {
        let savedConfig;
        try {
            savedConfig = JSON.parse(sessionStorage.getItem(MONITORING_CONFIG_STORAGE_KEY) || 'null');
        } catch {
            sessionStorage.removeItem(MONITORING_CONFIG_STORAGE_KEY);
            return;
        }
        if (!savedConfig) return;

        if (savedConfig.domain) updateMonitoringUI(savedConfig.domain);
        Object.entries(savedConfig.checks || {}).forEach(([checkId, checked]) => {
            const item = document.getElementById(checkId);
            const box = item?.querySelector('.mon-check-box');
            if (!box) return;
            box.setAttribute('data-checked', checked ? 'true' : 'false');
            box.setAttribute('aria-checked', checked ? 'true' : 'false');
            item.classList.toggle('checked', Boolean(checked));
        });
        const frequencyButton = document.querySelector(`.mon-freq-btn[data-value="${savedConfig.frequency}"]`);
        if (frequencyButton) {
            document.querySelectorAll('.mon-freq-btn').forEach(button => button.classList.remove('active'));
            frequencyButton.classList.add('active');
        }
        updateMonitoringSummary();
    }

    function showAuthError(message) {
        if (!errorMsg) return;
        errorMsg.textContent = message;
        errorMsg.classList.remove('hidden');
    }

    function renderAuthentication(session) {
        currentSession = session || null;
        const isAuthenticated = Boolean(currentSession?.user);
        if (monAnonymousActions) monAnonymousActions.classList.toggle('hidden', isAuthenticated);
        if (monAuthenticatedActions) monAuthenticatedActions.classList.toggle('hidden', !isAuthenticated);
        if (monAuthGate) monAuthGate.classList.toggle('is-authenticated', isAuthenticated);
        if (monAuthUser) {
            monAuthUser.textContent = isAuthenticated
                ? `Signed in as ${currentSession.user.email || 'Google user'}`
                : '';
        }
    }

    async function startGoogleSignIn() {
        if (!supabase || !isSupabaseConfigured) {
            showAuthError('Google sign-in is not configured for this SiteScope deployment.');
            return;
        }
        try {
            sessionStorage.setItem(MONITORING_CONFIG_STORAGE_KEY, JSON.stringify(getMonitoringConfig()));
            sessionStorage.setItem(AUTH_RETURN_STORAGE_KEY, 'monitoring');
            const { error } = await supabase.auth.signInWithOAuth({
                provider: 'google',
                options: { redirectTo: `${window.location.origin}${window.location.pathname}` }
            });
            if (error) throw error;
        } catch (error) {
            showAuthError(error.message || 'Unable to start Google sign-in. Please try again.');
        }
    }

    function saveMonitoringConfig() {
        if (!currentSession?.user) {
            startGoogleSignIn();
            return;
        }
        try {
            localStorage.setItem(`sitescope:monitoring-config:${currentSession.user.id}`, JSON.stringify(getMonitoringConfig()));
            if (monAuthUser) monAuthUser.textContent = 'Monitoring settings saved in this browser.';
        } catch {
            showAuthError('Unable to save monitoring settings in this browser.');
        }
    }

    async function signOut() {
        if (!supabase) return;
        const { error } = await supabase.auth.signOut();
        if (error) {
            showAuthError(error.message || 'Unable to sign out. Please try again.');
            return;
        }
        renderAuthentication(null);
    }

    async function initializeAuthentication() {
        if (!supabase || !isSupabaseConfigured) {
            renderAuthentication(null);
            return;
        }
        const { data, error } = await supabase.auth.getSession();
        if (error) showAuthError('Unable to restore your sign-in session.');
        renderAuthentication(data?.session || null);
        if (data?.session && sessionStorage.getItem(AUTH_RETURN_STORAGE_KEY) === 'monitoring') {
            restoreMonitoringConfig();
            sessionStorage.removeItem(AUTH_RETURN_STORAGE_KEY);
            showMonitoring();
        }
        supabase.auth.onAuthStateChange((event, session) => {
            renderAuthentication(session);
            if (event === 'SIGNED_IN' && sessionStorage.getItem(AUTH_RETURN_STORAGE_KEY) === 'monitoring') {
                window.setTimeout(() => {
                    restoreMonitoringConfig();
                    sessionStorage.removeItem(AUTH_RETURN_STORAGE_KEY);
                    showMonitoring();
                }, 0);
            }
        });
    }

    function hideAllMainSections() {
        if (resultsSection) resultsSection.classList.add('hidden');
        if (assessmentSection) assessmentSection.classList.add('hidden');
        if (monitoringSection) monitoringSection.classList.add('hidden');
    }

    function showOverview() {
        if (navOverview) navOverview.classList.add('active');
        if (navAssessment) navAssessment.classList.remove('active');
        if (navMonitoring) navMonitoring.classList.remove('active');
        hideAllMainSections();
        if (resultsSection) resultsSection.classList.remove('hidden');
    }

    function showAssessment() {
        if (navAssessment) navAssessment.classList.add('active');
        if (navOverview) navOverview.classList.remove('active');
        if (navMonitoring) navMonitoring.classList.remove('active');
        hideAllMainSections();
        if (assessmentSection) assessmentSection.classList.remove('hidden');
    }

    function showMonitoring() {
        if (navMonitoring) navMonitoring.classList.add('active');
        if (navOverview) navOverview.classList.remove('active');
        if (navAssessment) navAssessment.classList.remove('active');
        if (lastAnalysisData && lastAnalysisData.domain) {
            updateMonitoringUI(lastAnalysisData.domain);
        }
        hideAllMainSections();
        if (monitoringSection) monitoringSection.classList.remove('hidden');
        updateMonitoringSummary();
    }

    if (navOverview) navOverview.addEventListener('click', (e) => { e.preventDefault(); showOverview(); });
    if (navAssessment) navAssessment.addEventListener('click', (e) => { e.preventDefault(); showAssessment(); });
    if (navMonitoring) navMonitoring.addEventListener('click', (e) => { e.preventDefault(); showMonitoring(); });

    // Auth flows
    const monSigninBtn = document.getElementById('mon-signin-btn');

    if (monSigninBtn) monSigninBtn.addEventListener('click', startGoogleSignIn);
    if (monSaveBtn) monSaveBtn.addEventListener('click', saveMonitoringConfig);
    if (monLogoutBtn) monLogoutBtn.addEventListener('click', signOut);

    // Checkbox toggles for monitoring checks
    document.querySelectorAll('.mon-check-box').forEach(box => {
        const toggle = () => {
            const checked = box.getAttribute('data-checked') !== 'true';
            box.setAttribute('data-checked', checked ? 'true' : 'false');
            box.setAttribute('aria-checked', checked ? 'true' : 'false');
            box.closest('.mon-check-item').classList.toggle('checked', checked);
            updateMonitoringSummary();
        };
        box.addEventListener('click', toggle);
        box.addEventListener('keydown', (e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); toggle(); } });
        // Set initial visual state
        const isChecked = box.getAttribute('data-checked') === 'true';
        box.closest('.mon-check-item').classList.toggle('checked', isChecked);
    });

    // Frequency pill selection
    const freqGrid = document.getElementById('mon-freq-grid');
    if (freqGrid) {
        freqGrid.querySelectorAll('.mon-freq-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                freqGrid.querySelectorAll('.mon-freq-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                updateMonitoringSummary();
            });
        });
    }



    // ----- Security Assessment handling -----
    const assessmentForm = document.getElementById('assessment-form');
    const assessmentResultDiv = document.getElementById('assessment-result');
    const riskLevelSpan = document.getElementById('risk-level');
    const alreadyList = document.getElementById('already-list');
    const reviewList = document.getElementById('review-list');
    const recList = document.getElementById('rec-list');

    function computeRiskScore(bizSize, dataHandled, analysis) {
        let score = 0;
        // 1. SSL check
        if (analysis.ssl && typeof analysis.ssl.daysRemaining === 'number') {
            if (analysis.ssl.daysRemaining <= 0) score += 3;
            else if (analysis.ssl.daysRemaining <= 14) score += 2;
        }

        // 2. Security headers (score is count of present headers 0..4)
        if (analysis.security && analysis.security.headers && typeof analysis.security.headers.score === 'number') {
            const hdrScore = analysis.security.headers.score;
            if (hdrScore === 0) score += 2;
            else if (hdrScore < 3) score += 1;
        }

        // 3. Email security
        if (analysis.security && analysis.security.email) {
            const em = analysis.security.email;
            if (em.hasMx) {
                if (!em.hasSpf && !em.hasDmarc) score += 2;
                else if (!em.hasSpf || !em.hasDmarc) score += 1;
            }
        }

        // 4. Business size impact
        if (bizSize === 'medium') score += 1;
        if (bizSize === 'organization') score += 2;

        // 5. Data sensitivity impact
        if (['customer', 'accounts'].includes(dataHandled)) score += 1;
        if (['payments', 'sensitive'].includes(dataHandled)) score += 2;

        return score;
    }

    function mapScoreToRisk(score) {
        if (score <= 1) return 'Low';
        if (score <= 3) return 'Medium';
        if (score <= 5) return 'High';
        return 'Critical';
    }

    // Setup interactive pill buttons for assessment form options
    document.querySelectorAll('.option-pills').forEach(container => {
        const selectId = container.dataset.selectId;
        const targetSelect = document.getElementById(selectId);
        if (!targetSelect) return;

        container.querySelectorAll('.option-pill').forEach(pill => {
            pill.addEventListener('click', () => {
                container.querySelectorAll('.option-pill').forEach(btn => btn.classList.remove('active'));
                pill.classList.add('active');
                targetSelect.value = pill.dataset.value;
            });
        });
    });

    function populateAssessment(analysis) {
        const bizSize = document.getElementById('biz-size').value;
        const dataHandled = document.getElementById('data-handled').value;
        const score = computeRiskScore(bizSize, dataHandled, analysis);
        const risk = mapScoreToRisk(score);

        const riskBadge = document.getElementById('risk-badge');
        const riskExplanation = document.getElementById('risk-explanation');
        if (riskLevelSpan) riskLevelSpan.textContent = risk.toUpperCase();

        if (riskBadge) {
            riskBadge.className = `risk-badge risk-${risk.toLowerCase()}`;
        }

        if (riskExplanation) {
            if (risk === 'Low') {
                riskExplanation.textContent = 'Low security risk detected. Your domain currently maintains essential technical security controls for its profile.';
            } else if (risk === 'Medium') {
                riskExplanation.textContent = 'Moderate security risk detected. Review identified technical configuration areas or data security requirements.';
            } else if (risk === 'High') {
                riskExplanation.textContent = 'High security risk detected. Essential security headers, email authentication, or certificate controls require review.';
            } else {
                riskExplanation.textContent = 'Critical security risk detected. Essential security controls are missing or expiring. Immediate action recommended.';
            }
        }

        const emailSec = analysis.security?.email;
        const headersSec = analysis.security?.headers;

        // 1. What is already in place
        alreadyList.innerHTML = '';
        const addAlready = (text) => {
            const li = document.createElement('li');
            li.innerHTML = `<span class="list-icon icon-green">✓</span><span>${text}</span>`;
            alreadyList.appendChild(li);
        };

        if (analysis.ssl && (analysis.ssl.valid || analysis.ssl.daysRemaining > 0)) {
            addAlready('Valid SSL certificate');
        }
        if (headersSec && typeof headersSec.score === 'number' && headersSec.score >= 3) {
            addAlready('Key security headers present');
        }
        if (emailSec && emailSec.hasSpf && emailSec.hasDmarc) {
            addAlready('SPF and DMARC configured');
        }
        if (alreadyList.children.length === 0) {
            addAlready('None identified from automated checks');
        }

        // 2. Areas to review
        reviewList.innerHTML = '';
        const addReview = (text, isClean = false) => {
            const li = document.createElement('li');
            const iconClass = isClean ? 'icon-green' : 'icon-amber';
            const iconChar = isClean ? '✓' : '!';
            li.innerHTML = `<span class="list-icon ${iconClass}">${iconChar}</span><span>${text}</span>`;
            reviewList.appendChild(li);
        };

        if (analysis.ssl && typeof analysis.ssl.daysRemaining === 'number' && analysis.ssl.daysRemaining <= 14) {
            addReview('SSL certificate expiring soon or expired');
        }
        if (headersSec && typeof headersSec.score === 'number' && headersSec.score < 3) {
            addReview('Missing or weak security headers');
        }
        if (emailSec && emailSec.hasMx && (!emailSec.hasSpf || !emailSec.hasDmarc)) {
            addReview('Email security (SPF/DMARC) incomplete');
        }
        if (reviewList.children.length === 0) {
            addReview('No critical technical issues were identified.', true);
        }

        // 3. Recommended priorities (Numbered list 01, 02...)
        recList.innerHTML = '';
        let recIndex = 1;
        const addRec = (title, desc) => {
            const numStr = recIndex < 10 ? `0${recIndex}` : `${recIndex}`;
            recIndex++;
            const item = document.createElement('div');
            item.className = 'rec-item';
            item.innerHTML = `
                <div class="rec-number">${numStr}</div>
                <div class="rec-body">
                    <div class="rec-title">${title}</div>
                    <div class="rec-desc">${desc}</div>
                </div>
            `;
            recList.appendChild(item);
        };

        if (analysis.ssl && typeof analysis.ssl.daysRemaining === 'number' && analysis.ssl.daysRemaining <= 14) {
            addRec('SSL Certificate Renewal', 'Renew or replace SSL certificate before expiration.');
        }
        if (headersSec && typeof headersSec.score === 'number' && headersSec.score < 3) {
            addRec('Security Headers Implementation', 'Implement missing security headers (e.g., CSP, X-Content-Type-Options, HSTS).');
        }
        if (emailSec && emailSec.hasMx && (!emailSec.hasSpf || !emailSec.hasDmarc)) {
            addRec('Email Security Configuration', 'Configure SPF and DMARC records for email authentication.');
        }
        if (['customer', 'accounts', 'payments', 'sensitive'].includes(dataHandled)) {
            addRec('Data Protection & Access Control', 'Enforce multi-factor authentication (MFA) and data encryption for sensitive user data.');
        }
        if (['medium', 'organization'].includes(bizSize)) {
            addRec('Security Monitoring & Audit', 'Establish formal security monitoring, incident response, and regular vulnerability scans.');
        }
        if (recIndex === 1) {
            addRec('Baseline Security Maintenance', 'Maintain existing security controls and perform routine software updates.');
        }

        assessmentResultDiv.classList.remove('hidden');
        assessmentResultDiv.style.display = 'flex';
    }

    if (assessmentForm) {
        assessmentForm.addEventListener('submit', (e) => {
            e.preventDefault();
            if (!lastAnalysisData) {
                alert('Run a domain analysis first (Overview) before running assessment.');
                return;
            }
            populateAssessment(lastAnalysisData);
        });
    }

    function openDetailTab(tabName) {
        sharedDetailPanel.classList.remove('hidden');
        switchDetailTab(tabName);
        sharedDetailPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    function switchDetailTab(tabName) {
        document.querySelectorAll('.detail-tab-btn').forEach(btnItem => {
            if (btnItem.dataset.tab === tabName) btnItem.classList.add('active');
            else btnItem.classList.remove('active');
        });

        document.querySelectorAll('.tab-pane').forEach(pane => {
            if (pane.id === `tab-content-${tabName}`) {
                pane.classList.remove('hidden');
                pane.classList.add('active');
            } else {
                pane.classList.add('hidden');
                pane.classList.remove('active');
            }
        });
    }

    // DNS Propagation controls are independent from the main website analysis.
    recheckPropBtn.addEventListener('click', () => {
        const hostname = propagationHostnameInput.value.trim();
        if (!hostname) {
            propExplanation.textContent = 'Enter a hostname or domain to check propagation.';
            propagationHostnameInput.focus();
            return;
        }
        fetchDnsPropagation(hostname, recordTypeSelect.value);
    });

    propagationHostnameInput.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
            event.preventDefault();
            recheckPropBtn.click();
        }
    });

    async function runFullCheck(domain) {
        currentDomain = domain;
        scannedDomainName.textContent = domain;
        scanTimestamp.textContent = `Last checked: ${new Date().toLocaleTimeString()}`;

        // Reset UI
        errorMsg.classList.add('hidden');
        resultsSection.classList.add('hidden');
        sharedDetailPanel.classList.add('hidden');
        loader.classList.remove('hidden');
        btn.disabled = true;

        try {
            const response = await fetch(`${API_BASE}/check`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || 'Failed to analyze domain');
            }

            lastAnalysisData = data; // store for Security Assessment use
            updateMonitoringUI(data.domain);
            renderTopSummary(data);
            renderSecurityAndInfra(data);
            renderTechnology(data);
            renderReputation(data);
            renderHealth(data);
            resultsSection.classList.remove('hidden');
            // Ensure navigation is visible and default view is Overview after analysis
            if (topNav) topNav.classList.remove('hidden');
            showOverview();

            // Default this independent lookup to the analyzed domain without changing scan state.
            propagationHostnameInput.value = data.domain;
            fetchDnsPropagation(data.domain, recordTypeSelect.value);

        } catch (error) {
            errorMsg.textContent = error.message || 'Unable to connect to SiteScope backend service.';
            errorMsg.classList.remove('hidden');
        } finally {
            loader.classList.add('hidden');
            btn.disabled = false;
        }
    }

    function renderStatusChips(container, statuses) {
        const values = (Array.isArray(statuses) ? statuses : [statuses])
            .flatMap(status => typeof status === 'string' ? status.split(/\s*,\s*/) : [status])
            .map(status => String(status).trim())
            .filter(Boolean);

        container.replaceChildren(...values.map(status => {
            const chip = document.createElement('span');
            chip.className = 'status-chip';
            chip.textContent = status;
            return chip;
        }));
        container.classList.add('status-chip-list');
    }
    function renderTopSummary(data) {
        // 1. WEBSITE CARD & TAB
        if (data.website && data.website.reachable) {
            sumWebDot.innerHTML = '<span class="status-dot dot-success"></span> Online';
            sumWebCode.textContent = `HTTP ${data.website.statusCode}`;
            sumWebTime.textContent = `${data.website.responseTimeMs} ms response`;

            detWebUrl.textContent = data.website.finalUrl || `https://${data.domain}`;
            detWebStatus.textContent = `${data.website.statusCode} OK`;
            detWebTime.textContent = `${data.website.responseTimeMs} ms`;
            detWebHttps.textContent = data.website.isHttps ? 'Active (HTTPS)' : 'Insecure (HTTP)';
            detWebRedirects.textContent = data.website.redirectInfo || 'None';
            detWebServer.textContent = data.website.server || 'Protected / Undisclosed';
        } else {
            sumWebDot.innerHTML = '<span class="status-dot dot-danger"></span> Offline';
            sumWebCode.textContent = 'Connection Failed';
            sumWebTime.textContent = 'Unreachable';

            detWebUrl.textContent = `http://${data.domain}`;
            detWebStatus.textContent = 'Failed';
            detWebTime.textContent = 'N/A';
            detWebHttps.textContent = 'Unavailable';
            detWebRedirects.textContent = 'N/A';
            detWebServer.textContent = 'N/A';
        }

        // 2. SSL CERTIFICATE CARD & TAB
        if (data.ssl && data.ssl.daysRemaining !== undefined) {
            const days = data.ssl.daysRemaining;
            if (days > 14) {
                sumSslDot.innerHTML = '<span class="status-dot dot-success"></span> Valid';
                sumSslStatusText.textContent = 'Certificate Valid';
            } else if (days >= 0) {
                sumSslDot.innerHTML = '<span class="status-dot dot-warning"></span> Expiring Soon';
                sumSslStatusText.textContent = 'Expiring Soon';
            } else {
                sumSslDot.innerHTML = '<span class="status-dot dot-danger"></span> Expired';
                sumSslStatusText.textContent = 'Expired';
            }
            sumSslDays.textContent = `Expires in ${days} days`;

            detSslIssuer.textContent = data.ssl.issuer || 'Unknown';
            detSslFrom.textContent = data.ssl.validFrom ? new Date(data.ssl.validFrom).toLocaleDateString() : 'Unknown';
            detSslTo.textContent = data.ssl.validTo ? new Date(data.ssl.validTo).toLocaleDateString() : 'Unknown';
            detSslDays.textContent = `${days} days`;
            detSslMatch.textContent = data.ssl.hostnameMatch ? 'Match Confirmed' : 'Mismatch';
            detSslProto.textContent = data.ssl.protocol || 'TLS 1.3';
            detSslChain.textContent = data.ssl.certChain || 'Valid';
        } else {
            sumSslDot.innerHTML = '<span class="status-dot dot-warning"></span> Not Found';
            sumSslStatusText.textContent = 'No Certificate';
            sumSslDays.textContent = 'SSL unavailable';

            detSslIssuer.textContent = 'N/A';
            detSslFrom.textContent = 'N/A';
            detSslTo.textContent = 'N/A';
            detSslDays.textContent = 'N/A';
            detSslMatch.textContent = 'N/A';
            detSslProto.textContent = 'N/A';
            detSslChain.textContent = 'None';
        }

        // 3. DNS CARD & TAB
        const primaryIp = (data.network?.resolvedIpv4 && data.network.resolvedIpv4.length > 0)
            ? data.network.resolvedIpv4[0]
            : 'No IPv4';

        if (data.dns && (data.dns.A?.length > 0 || data.dns.AAAA?.length > 0)) {
            sumDnsDot.innerHTML = '<span class="status-dot dot-success"></span> Working';
            sumDnsIp.textContent = primaryIp;

            const fmt = (arr) => (!arr || arr.length === 0) ? 'None' : (typeof arr[0] === 'string' ? arr.join(', ') : arr.map(r => r.exchange || r.value || JSON.stringify(r)).join(', '));
            detDnsA.textContent = fmt(data.dns.A);
            detDnsAaaa.textContent = fmt(data.dns.AAAA);
            detDnsCname.textContent = fmt(data.dns.CNAME);
            detDnsMx.textContent = fmt(data.dns.MX);
            detDnsNs.textContent = fmt(data.dns.NS);
            renderTxtRecords(detDnsTxt, data.dns.TXT);
        } else {
            sumDnsDot.innerHTML = '<span class="status-dot dot-danger"></span> Issue';
            sumDnsIp.textContent = 'No IP resolved';

            detDnsA.textContent = 'None';
            detDnsAaaa.textContent = 'None';
            detDnsCname.textContent = 'None';
            detDnsMx.textContent = 'None';
            detDnsNs.textContent = 'None';
            renderPlainDnsValue(detDnsTxt, 'None');
        }

        // 4. DOMAIN STATUS CARD & TAB
        const daysExp = data.domainStatus?.daysUntilExpiry;
        if (data.domainStatus && data.domainStatus.active) {
            sumDomainDot.innerHTML = '<span class="status-dot dot-success"></span> Active';
            sumDomainStatusText.textContent = 'Active';
            sumDomainExp.textContent = daysExp !== null && daysExp !== undefined
                ? `Expires in ${daysExp} days`
                : (data.domainStatus.expiryDate ? `Expires ${data.domainStatus.expiryDate}` : 'Nameservers active');

            if (detDomName) detDomName.textContent = data.domain;
            if (detDomRegistrar) detDomRegistrar.textContent = data.rdap?.registrar || data.domainStatus?.registrar || 'N/A';
            if (detDomCreated) detDomCreated.textContent = data.rdap?.creationDate ? new Date(data.rdap.creationDate).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : 'N/A';
            if (detDomUpdated) detDomUpdated.textContent = data.rdap?.updatedDate ? new Date(data.rdap.updatedDate).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : 'N/A';
            if (detDomExpires) detDomExpires.textContent = data.domainStatus?.expiryDate || (data.rdap?.expiryDate ? new Date(data.rdap.expiryDate).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : 'N/A');
            if (detDomStatus) renderStatusChips(detDomStatus, data.rdap?.status || (data.domainStatus?.active ? 'Active' : 'Inactive'));
            if (detDomNs) detDomNs.textContent = (data.dns?.NS || []).join(', ') || 'None';
            if (detDomPrivacy) detDomPrivacy.textContent = data.rdap?.privacyNotice || 'Registrant information is not publicly available in the returned RDAP data.';
        } else {
            sumDomainDot.innerHTML = '<span class="status-dot dot-warning"></span> Inactive';
            sumDomainStatusText.textContent = 'Check NS';
            sumDomainExp.textContent = 'No active nameservers';

            if (detDomName) detDomName.textContent = data.domain;
            if (detDomRegistrar) detDomRegistrar.textContent = 'N/A';
            if (detDomCreated) detDomCreated.textContent = 'N/A';
            if (detDomUpdated) detDomUpdated.textContent = 'N/A';
            if (detDomExpires) detDomExpires.textContent = 'N/A';
            if (detDomStatus) renderStatusChips(detDomStatus, 'Inactive / Issue');
            if (detDomNs) detDomNs.textContent = 'None';
            if (detDomPrivacy) detDomPrivacy.textContent = 'N/A';
        }
    }

    function renderSecurityAndInfra(data) {
        const emailSec = data.security?.email || {};

        // 1. EMAIL SECURITY CARD (Individual breakdown with status indicators)
        let mxText = '<span class="status-dot dot-warning"></span> No record';
        if (emailSec.hasMx) {
            const count = emailSec.mx.length;
            mxText = `<span class="status-dot dot-success"></span> Configured · ${count} server${count === 1 ? '' : 's'}`;
        }

        let spfText = '<span class="status-dot dot-warning"></span> Needs attention';
        if (emailSec.hasSpf) {
            spfText = '<span class="status-dot dot-success"></span> Configured';
        }

        let dkimText = '<span class="status-dot dot-neutral"></span> Could not be verified';
        if ((emailSec.dkimSelectors || []).length > 0) {
            dkimText = `<span class="status-dot dot-success"></span> Detected · ${emailSec.dkimSelectors.join(', ')}`;
        }

        let dmarcText = '<span class="status-dot dot-danger"></span> Not found';
        if (emailSec.hasDmarc) {
            const policy = emailSec.dmarcPolicy ? `p=${emailSec.dmarcPolicy}` : 'configured';
            dmarcText = `<span class="status-dot dot-success"></span> Configured · ${policy}`;
        }

        securityChecklist.innerHTML = `
            <div class="info-item">
                <span class="info-item-label">MX</span>
                <span class="status-indicator">${mxText}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">SPF</span>
                <span class="status-indicator">${spfText}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">DKIM</span>
                <span class="status-indicator">${dkimText}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">DMARC</span>
                <span class="status-indicator">${dmarcText}</span>
            </div>
        `;

        // 2. IP & HOSTING CARD (Beginner-friendly labels & compact layout)
        const cdnName = data.website?.cdn;
        const webServerVal = data.website?.server || 'Not determined';
        const publicIps = (data.network?.resolvedIpv4 || []).join(', ') || 'None';
        const asnVal = data.network?.asn || 'Not available';

        const cdnText = cdnName
            ? `<span class="status-dot dot-success"></span> ${cdnName} detected`
            : '<span class="status-dot dot-neutral"></span> None detected';

        const serverText = webServerVal !== 'Not determined' && webServerVal !== 'Undisclosed'
            ? `<span class="status-dot dot-success"></span> ${webServerVal}`
            : '<span class="status-dot dot-neutral"></span> Not determined';

        const asnText = asnVal !== 'Not available' && asnVal !== 'N/A'
            ? `<span class="status-dot dot-success"></span> ${asnVal}`
            : '<span class="status-dot dot-neutral"></span> Not available';

        hostingInfoList.innerHTML = `
            <div class="info-item">
                <span class="info-item-label">Public IP</span>
                <span class="info-item-value">${publicIps}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">CDN / Proxy</span>
                <span class="status-indicator">${cdnText}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">Web Server</span>
                <span class="status-indicator">${serverText}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">Network / ASN</span>
                <span class="status-indicator">${asnText}</span>
            </div>
        `;
    }

    // ─── Technology Rendering ───────────────────────────────────────────────────
    function renderTechnology(data) {
        const techs = data.technology || [];

        // ── Compact summary panel ──
        if (techs.length === 0) {
            technologySummaryList.innerHTML = `
                <div class="info-item">
                    <span class="info-item-label">Technology</span>
                    <span class="status-indicator"><span class="status-dot dot-neutral"></span> Could not be determined</span>
                </div>
            `;
        } else {
            // Display up to 4 most important detections with friendly labels
            const categoryLabels = {
                'CMS': 'Website platform',
                'Web Server': 'Web server',
                'CDN / Proxy': 'CDN / Proxy',
                'Language / Runtime': 'Language',
                'Frontend Framework': 'Framework',
                'JavaScript Library': 'JS Library',
                'E-commerce': 'E-commerce',
                'Analytics': 'Analytics'
            };

            // Prioritize: CMS > Web Server > CDN > Language > Framework > JS Library > E-commerce > Analytics
            const priorities = ['CMS', 'Web Server', 'CDN / Proxy', 'Language / Runtime', 'Frontend Framework', 'JavaScript Library', 'E-commerce', 'Analytics'];
            const shown = [];
            const seenCategories = new Set();

            for (const cat of priorities) {
                if (shown.length >= 4) break;
                const match = techs.find(t => t.category === cat && !seenCategories.has(t.category));
                if (match) {
                    seenCategories.add(match.category);
                    shown.push(match);
                }
            }

            // Fill remaining slots with other detections
            for (const t of techs) {
                if (shown.length >= 4) break;
                if (!shown.includes(t) && !seenCategories.has(t.category)) {
                    seenCategories.add(t.category);
                    shown.push(t);
                }
            }

            technologySummaryList.innerHTML = shown.map(t => {
                const label = categoryLabels[t.category] || t.category;
                const dotClass = t.confidence === 'Detected' ? 'dot-success' : 'dot-warning';
                const displayName = t.confidence === 'Likely' ? `Likely ${t.name}` : t.name;
                return `
                    <div class="info-item">
                        <span class="info-item-label">${label}</span>
                        <span class="status-indicator"><span class="status-dot ${dotClass}"></span> ${displayName}</span>
                    </div>
                `;
            }).join('');
        }

        // ── Detailed technology tab ──
        if (techs.length === 0) {
            techDetailContent.innerHTML = '<p class="tech-detail-empty">Technology could not be determined for this domain. No confident detections from publicly observable evidence.</p>';
            return;
        }

        // Group by category
        const groups = {};
        for (const t of techs) {
            if (!groups[t.category]) groups[t.category] = [];
            groups[t.category].push(t);
        }

        const categoryOrder = ['CMS', 'Web Server', 'CDN / Proxy', 'Language / Runtime', 'Frontend Framework', 'JavaScript Library', 'E-commerce', 'Analytics'];
        const sortedCategories = Object.keys(groups).sort((a, b) => {
            const ia = categoryOrder.indexOf(a);
            const ib = categoryOrder.indexOf(b);
            return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
        });

        techDetailContent.innerHTML = sortedCategories.map(cat => {
            const items = groups[cat];
            return `
                <div class="tech-category-group">
                    <div class="tech-category-label">${cat}</div>
                    ${items.map(t => {
                const badgeClass = t.confidence === 'Detected' ? 'confidence-detected' : 'confidence-likely';
                return `
                            <div class="tech-det-item">
                                <div class="tech-det-header">
                                    <span class="tech-det-name">${t.name}</span>
                                    <span class="tech-confidence-badge ${badgeClass}">${t.confidence}</span>
                                </div>
                                <div class="tech-det-evidence">${t.evidence}</div>
                            </div>
                        `;
            }).join('')}
                </div>
            `;
        }).join('');
    }

    async function fetchDnsPropagation(hostname, recordType) {
        currentDnsValue.textContent = 'Querying...';
        propMatchCount.textContent = 'Querying resolvers...';
        if (propPercentageBadge) propPercentageBadge.textContent = '0%';
        propExplanation.textContent = 'Checking DNS across multiple public resolvers...';
        propProgressFill.style.width = '20%';

        // Professional loading state with placeholder rows
        propTableBody.innerHTML = `
            <tr><td>Google Public DNS</td><td>Google</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
            <tr><td>Cloudflare DNS</td><td>Cloudflare</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
            <tr><td>Quad9 Security</td><td>Quad9</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
            <tr><td>OpenDNS / Cisco</td><td>Cisco</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
        `;

        techDetailsBody.innerHTML = `<tr><td colspan="4" class="text-center">Query in progress...</td></tr>`;

        try {
            const response = await fetch(`${API_BASE}/dns-propagation`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: hostname, recordType })
            });

            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Propagation query failed');

            renderPropagationSection(data);

        } catch (err) {
            currentDnsValue.textContent = 'No record found';
            propMatchCount.textContent = 'Query Error';
            if (propPercentageBadge) propPercentageBadge.textContent = '0%';
            propExplanation.textContent = err.message || 'Could not retrieve DNS propagation data for this record.';
            propProgressFill.style.width = '0%';
            propTableBody.innerHTML = `
                <tr>
                    <td colspan="4" class="text-center" style="padding: 0.75rem; color: var(--status-danger);">
                        Propagation test failed. Please try rechecking.
                    </td>
                </tr>
            `;
            techDetailsBody.innerHTML = `<tr><td colspan="4" class="text-center">Query failed.</td></tr>`;
        }
    }

    function renderPropagationSection(data) {
        if (data.recordType === 'TXT') {
            renderTxtRecords(currentDnsValue, data.primaryValues || []);
        } else {
            renderPlainDnsValue(currentDnsValue, data.primaryValue || 'No record found');
        }
        // Compute resolver statistics
        const totalResolvers = data.resolvers ? data.resolvers.length : 0;
        const respondingResolvers = data.resolvers ? data.resolvers.filter(r => r.computedStatus !== 'Unavailable').length : 0;
        const matchingResolvers = data.resolvers ? data.resolvers.filter(r => r.computedStatus === 'Match').length : 0;
        const noRecordResolvers = data.resolvers ? data.resolvers.filter(r => r.computedStatus === 'No Record').length : 0;
        const unavailableResolvers = data.resolvers ? data.resolvers.filter(r => r.computedStatus === 'Unavailable').length : 0;
        // Update summary line
        propMatchCount.textContent = `${matchingResolvers} of ${respondingResolvers} responding resolvers match · ${data.percentage}%`;
        // Update detailed info lines
        const propMatchingInfo = document.getElementById('prop-matching-info');
        const propNoRecordInfo = document.getElementById('prop-no-record-info');
        const propUnavailableInfo = document.getElementById('prop-unavailable-info');
        if (propMatchingInfo) propMatchingInfo.textContent = `${matchingResolvers} responders returned the current DNS value.`;
        if (propNoRecordInfo) propNoRecordInfo.textContent = `${noRecordResolvers} responders returned no record.`;
        if (propUnavailableInfo) propUnavailableInfo.textContent = `${unavailableResolvers} resolvers were unavailable.`;
        if (propPercentageBadge) if (propPercentageBadge) propPercentageBadge.textContent = `${data.percentage}%`;
        propExplanation.textContent = data.primaryValues?.length ? `${data.percentage}% of responding resolvers match.` : (data.explanationText || `No ${data.recordType} records found.`);
        propProgressFill.style.width = `${data.percentage}%`;

        if (!data.resolvers || data.resolvers.length === 0) {
            propTableBody.innerHTML = '<tr><td colspan="4" class="text-center">No resolver response received.</td></tr>';
            techDetailsBody.innerHTML = '<tr><td colspan="4" class="text-center">No query detail.</td></tr>';
            return;
        }

        // Render main resolver table
        propTableBody.innerHTML = data.resolvers.map(r => {
            let returnedVal = 'No Record';
            if (r.values && r.values.length > 0) {
                returnedVal = r.values.join(', ');
            } else if (r.computedStatus === 'Unavailable') {
                returnedVal = '—';
            }

            let dotClass = 'dot-success';
            if (r.computedStatus === 'Unavailable') dotClass = 'dot-danger';
            else if (r.computedStatus === 'No Record') dotClass = 'dot-warning';
            else if (r.computedStatus !== 'Match') dotClass = 'dot-warning';

            const statusText = `<span class="status-indicator"><span class="status-dot ${dotClass}"></span> ${r.statusLabel || r.computedStatus}</span>`;

            return `
                <tr>
                    <td><strong>${r.name || r.provider}</strong></td>
                    <td>${r.provider}</td>
                    <td class="dns-value-cell">${data.recordType === 'TXT' ? txtRecordsMarkup(r.values || []) : `<code>${escapeHtml(returnedVal)}</code>`}</td>
                    <td class="text-right">${statusText}</td>
                </tr>
            `;
        }).join('');
        propTableBody.querySelectorAll('.txt-copy-btn').forEach(button => button.addEventListener('click', () => copyTxtRecord(button)));

        // Render Collapsible Technical Query Details Table
        techDetailsBody.innerHTML = data.resolvers.map(r => `
            <tr>
                <td>${r.ip}</td>
                <td>${r.provider}</td>
                <td>${r.responseTimeMs > 0 ? r.responseTimeMs + ' ms' : '--'}</td>
                <td>${r.queryStatus}</td>
            </tr>
        `).join('');
    }

    function renderReputation(data) {
        const rep = data.reputation || {
            status: 'unavailable',
            message: 'Reputation checking is currently unavailable.',
            reason: 'API key is not configured.',
            source: 'Google Safe Browsing',
            checkedAt: new Date().toISOString()
        };

        const repStatusIndicator = document.getElementById('rep-status-indicator');
        const repExplanationText = document.getElementById('rep-explanation-text');

        const detRepSource = document.getElementById('det-rep-source');
        const detRepStatus = document.getElementById('det-rep-status');
        const detRepTime = document.getElementById('det-rep-time');
        const detRepReason = document.getElementById('det-rep-reason');

        let dotClass = 'dot-neutral';
        let labelText = 'Check unavailable';
        let explanationText = 'Reputation checking is currently unavailable.';
        let detailStatusText = 'Unavailable';

        if (rep.status === 'clear' || rep.status === 'safe') {
            dotClass = 'dot-success';
            labelText = 'No known unsafe status detected.';
            explanationText = 'No known unsafe status detected.';
            detailStatusText = 'Clear';
        } else if (rep.status === 'warning') {
            dotClass = 'dot-warning';
            labelText = 'Warning detected';
            explanationText = 'Warning detected on website.';
            detailStatusText = 'Warning detected';
        } else {
            dotClass = 'dot-neutral';
            labelText = 'Check unavailable';
            explanationText = 'Reputation checking is currently unavailable.';
            detailStatusText = 'Unavailable';
        }

        if (repStatusIndicator) {
            repStatusIndicator.innerHTML = `<span class="status-dot ${dotClass}"></span> ${labelText}`;
        }

        if (repExplanationText) {
            repExplanationText.textContent = explanationText;
        }

        if (detRepSource) detRepSource.textContent = rep.source || 'Google Safe Browsing';
        if (detRepStatus) detRepStatus.textContent = detailStatusText;
        if (detRepTime) {
            const timeStr = rep.checkedAt
                ? new Date(rep.checkedAt).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
                : new Date().toLocaleTimeString();
            detRepTime.textContent = timeStr;
        }
        if (detRepReason) detRepReason.textContent = rep.reason || 'API key is not configured.';
    }

    function renderHealth(data) {
        const healthPanel = document.getElementById('health-summary-panel');
        if (!healthPanel) return;

        let maxPoints = 0;
        let earnedPoints = 0;

        const attention = [];
        const good = [];

        // Evaluators return { points, max, display, status, findings: [{msg, type}] }
        const categories = {};

        // 1. Website (20 pts)
        let webPts = 0;
        let webMax = 20;
        let webStat = 'neutral', webDisp = 'Not checked';
        if (data.website) {
            if (data.website.reachable) {
                if (data.website.statusCode >= 200 && data.website.statusCode < 400) {
                    webPts = 20; webStat = 'good'; webDisp = 'Healthy';
                    good.push({ msg: `Website is reachable (HTTP ${data.website.statusCode})` });
                } else {
                    webPts = 10; webStat = 'warn'; webDisp = 'Warning';
                    attention.push({ msg: `Website returned status ${data.website.statusCode}`, type: 'warn' });
                }
            } else {
                webPts = 0; webStat = 'crit'; webDisp = 'Unreachable';
                attention.push({ msg: 'Website is unreachable', type: 'crit' });
            }
        }
        categories['web'] = { p: webPts, m: webMax, d: webDisp, s: webStat };

        // 2. SSL (20 pts)
        let sslPts = 0;
        let sslMax = 20;
        let sslStat = 'neutral', sslDisp = 'Not checked';
        if (data.ssl && data.ssl.issuer !== '--' && data.ssl.daysRemaining !== undefined) {
            if (data.ssl.valid && data.ssl.hostnameMatch) {
                if (data.ssl.daysRemaining > 14) {
                    sslPts = 20; sslStat = 'good'; sslDisp = 'Healthy';
                    good.push({ msg: `SSL certificate is valid (expires in ${data.ssl.daysRemaining} days)` });
                } else {
                    sslPts = 15; sslStat = 'warn'; sslDisp = 'Expiring Soon';
                    attention.push({ msg: `SSL certificate expires soon (${data.ssl.daysRemaining} days)`, type: 'warn' });
                }
            } else {
                sslPts = 0; sslStat = 'crit'; sslDisp = 'Invalid';
                attention.push({ msg: 'SSL certificate is invalid or mismatch', type: 'crit' });
            }
        } else if (data.ssl && data.ssl.daysRemaining === undefined) {
            sslPts = 0; sslStat = 'crit'; sslDisp = 'Not found';
            attention.push({ msg: 'No valid SSL certificate found', type: 'crit' });
        }
        categories['ssl'] = { p: sslPts, m: sslMax, d: sslDisp, s: sslStat };

        // 3. DNS (15 pts)
        let dnsPts = 0;
        let dnsMax = 15;
        let dnsStat = 'neutral', dnsDisp = 'Not checked';
        if (data.dns) {
            if ((data.dns.A && data.dns.A.length > 0) || (data.dns.AAAA && data.dns.AAAA.length > 0)) {
                dnsPts = 15; dnsStat = 'good'; dnsDisp = 'Healthy';
                good.push({ msg: 'DNS records successfully resolved' });
            } else {
                dnsPts = 0; dnsStat = 'crit'; dnsDisp = 'Failure';
                attention.push({ msg: 'Primary DNS records (A/AAAA) not found', type: 'crit' });
            }
        }
        categories['dns'] = { p: dnsPts, m: dnsMax, d: dnsDisp, s: dnsStat };

        // 4. Domain (10 pts)
        let domPts = 0;
        let domMax = 10;
        let domStat = 'neutral', domDisp = 'Not checked';
        if (data.domainStatus) {
            if (data.domainStatus.active) {
                if (data.domainStatus.daysUntilExpiry !== null && data.domainStatus.daysUntilExpiry < 30) {
                    domPts = 5; domStat = 'warn'; domDisp = 'Expiring Soon';
                    attention.push({ msg: `Domain expires in ${data.domainStatus.daysUntilExpiry} days`, type: 'warn' });
                } else {
                    domPts = 10; domStat = 'good'; domDisp = 'Healthy';
                    good.push({ msg: 'Domain nameservers are active' });
                }
            } else {
                domPts = 0; domStat = 'crit'; domDisp = 'Inactive';
                attention.push({ msg: 'Domain is inactive (no active nameservers)', type: 'crit' });
            }
        }
        categories['dom'] = { p: domPts, m: domMax, d: domDisp, s: domStat };

        // 5. Email Security (15 pts)
        let emlPts = 0;
        let emlMax = 15;
        let emlStat = 'neutral', emlDisp = 'Not checked';
        if (data.security && data.security.email) {
            const em = data.security.email;
            if (!em.hasMx) {
                // If there is no MX, it might not be meant for email, so we deduct some points for lack of protection
                emlPts = 5; emlStat = 'warn'; emlDisp = 'No MX records';
                attention.push({ msg: 'No MX records found for email capability', type: 'warn' });
            } else {
                if (em.hasSpf && em.hasDmarc) {
                    emlPts = 15; emlStat = 'good'; emlDisp = 'Healthy';
                    good.push({ msg: 'SPF and DMARC email security configured' });
                } else if (em.hasSpf || em.hasDmarc) {
                    emlPts = 10; emlStat = 'warn'; emlDisp = 'Partial';
                    attention.push({ msg: 'SPF or DMARC configuration is missing', type: 'warn' });
                } else {
                    emlPts = 5; emlStat = 'crit'; emlDisp = 'Vulnerable';
                    attention.push({ msg: 'Both SPF and DMARC are missing', type: 'crit' });
                }
            }
        }
        categories['eml'] = { p: emlPts, m: emlMax, d: emlDisp, s: emlStat };

        // 6. Security Headers (20 pts)
        let secPts = 0;
        let secMax = 20;
        let secStat = 'neutral', secDisp = 'Not checked';
        if (data.security && data.security.headers) {
            const sc = data.security.headers.score;
            if (sc >= 3) {
                secPts = 20; secStat = 'good'; secDisp = 'Healthy';
                good.push({ msg: 'Key security headers are present' });
            } else if (sc > 0) {
                secPts = 10; secStat = 'warn'; secDisp = 'Fair';
                attention.push({ msg: 'Some important security headers are missing', type: 'warn' });
            } else {
                secPts = 0; secStat = 'crit'; secDisp = 'Poor';
                attention.push({ msg: 'Major security headers are not configured', type: 'crit' });
            }
        }
        categories['sec'] = { p: secPts, m: secMax, d: secDisp, s: secStat };

        // 7. Reputation (Only if available)
        let repPts = 0;
        let repMax = 0;
        let repStat = 'neutral', repDisp = 'Not checked';
        if (data.reputation) {
            if (data.reputation.status === 'clear' || data.reputation.status === 'safe') {
                repMax = 20; repPts = 20; repStat = 'good'; repDisp = 'Healthy';
                good.push({ msg: 'No known unsafe status detected by Reputation checks' });
            } else if (data.reputation.status === 'warning') {
                repMax = 20; repPts = 0; repStat = 'crit'; repDisp = 'Warning';
                attention.push({ msg: 'Reputation check returned a warning/threat', type: 'crit' });
            } else {
                // Unavailable -> not factored into denominator Max
            }
        }
        categories['rep'] = { p: repPts, m: repMax, d: repDisp, s: repStat };

        // Calculate score
        for (const k in categories) {
            maxPoints += categories[k].m;
            earnedPoints += categories[k].p;
        }

        let score = maxPoints > 0 ? Math.round((earnedPoints / maxPoints) * 100) : 0;
        let overallStat = "Good";
        let overallClass = "status-good";
        if (score < 60) {
            overallStat = "Poor";
            overallClass = "status-critical";
        } else if (score < 80) {
            overallStat = "Fair";
            overallClass = "status-warning";
        } else {
            overallStat = "Good";
            overallClass = "status-good";
        }

        document.getElementById('health-score-number').textContent = maxPoints > 0 ? score : '--';
        const stEl = document.getElementById('health-score-status');
        stEl.textContent = overallStat;
        stEl.className = `health-score-status ${overallClass}`;
        document.getElementById('health-attention-count').textContent = attention.length === 1 ? '1 thing needs attention' : `${attention.length} things need attention`;
        // Add basis count line
        const completedChecks = Object.values(categories).filter(c => c.m > 0).length;
        const basisEl = document.getElementById('health-basis-count');
        if (basisEl) basisEl.textContent = `Based on ${completedChecks} completed checks`;

        // (Removed duplicate block; functionality already handled above)

        // Breakdown bindings
        for (const k in categories) {
            const el = document.getElementById(`hlth-${k}`);
            if (el) {
                el.textContent = categories[k].d;
                el.className = `health-val val-${categories[k].s.toLowerCase()}`;
            }
        }

        // Findings
        const attList = document.getElementById('findings-attention-list');
        const gdList = document.getElementById('findings-good-list');

        if (attention.length > 0) {
            attList.innerHTML = attention.map(a => `<li class="${a.type}">${a.msg}</li>`).join('');
        } else {
            attList.innerHTML = '<li>None</li>';
        }

        if (good.length > 0) {
            gdList.innerHTML = good.map(g => `<li>${g.msg}</li>`).join('');
        } else {
            gdList.innerHTML = '<li>None</li>';
        }

        healthPanel.classList.remove('hidden');
    }

    initializeAuthentication();
});
