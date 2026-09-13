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

    const API_BASE = 'http://localhost:5000/api';
    let currentDomain = '';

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

    // V2 DNS Propagation Record Type Dropdown & Recheck Button
    recordTypeSelect.addEventListener('change', () => {
        if (currentDomain) {
            fetchDnsPropagation(currentDomain, recordTypeSelect.value);
        }
    });

    recheckPropBtn.addEventListener('click', () => {
        if (currentDomain) {
            fetchDnsPropagation(currentDomain, recordTypeSelect.value);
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

            renderTopSummary(data);
            renderSecurityAndInfra(data);
            renderTechnology(data);
            renderReputation(data);
            resultsSection.classList.remove('hidden');

            // Fetch propagation automatically for currently selected record type
            fetchDnsPropagation(domain, recordTypeSelect.value);

        } catch (error) {
            errorMsg.textContent = error.message || 'Unable to connect to SiteScope backend service.';
            errorMsg.classList.remove('hidden');
        } finally {
            loader.classList.add('hidden');
            btn.disabled = false;
        }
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
            detDnsTxt.textContent = fmt(data.dns.TXT);
        } else {
            sumDnsDot.innerHTML = '<span class="status-dot dot-danger"></span> Issue';
            sumDnsIp.textContent = 'No IP resolved';

            detDnsA.textContent = 'None';
            detDnsAaaa.textContent = 'None';
            detDnsCname.textContent = 'None';
            detDnsMx.textContent = 'None';
            detDnsNs.textContent = 'None';
            detDnsTxt.textContent = 'None';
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
            if (detDomStatus) detDomStatus.textContent = data.rdap?.status || (data.domainStatus?.active ? 'Active' : 'Inactive');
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
            if (detDomStatus) detDomStatus.textContent = 'Inactive / Issue';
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

    async function fetchDnsPropagation(domain, recordType) {
        currentDnsValue.textContent = 'Querying...';
        propMatchCount.textContent = 'Querying resolvers...';
        propPercentageBadge.textContent = '0%';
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
                body: JSON.stringify({ domain, recordType })
            });

            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Propagation query failed');

            renderPropagationSection(data);

        } catch (err) {
            currentDnsValue.textContent = 'No record found';
            propMatchCount.textContent = 'Query Error';
            propPercentageBadge.textContent = '0%';
            propExplanation.textContent = 'Could not retrieve DNS propagation data for this record.';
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
        currentDnsValue.textContent = data.primaryValue || 'No record found';
        propMatchCount.textContent = data.summaryText || `${data.matchingCount} of ${data.successfulCount || data.totalTested} responding resolvers match`;
        propPercentageBadge.textContent = `${data.percentage}%`;
        propExplanation.innerHTML = data.explanationText || 'DNS propagation check completed.';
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
                    <td><code>${returnedVal}</code></td>
                    <td class="text-right">${statusText}</td>
                </tr>
            `;
        }).join('');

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
});
