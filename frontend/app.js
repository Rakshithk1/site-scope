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

    const detDomStatus = document.getElementById('det-dom-status');
    const detDomIp = document.getElementById('det-dom-ip');
    const detDomCdn = document.getElementById('det-dom-cdn');
    const detDomNs = document.getElementById('det-dom-ns');
    const detDomExp = document.getElementById('det-dom-exp');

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

    // Open Shared Detail Panel
    document.querySelectorAll('.open-detail-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const targetTab = btn.dataset.tab;
            openDetailTab(targetTab);
        });
    });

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
        document.querySelectorAll('.detail-tab-btn').forEach(btn => {
            if (btn.dataset.tab === tabName) btn.classList.add('active');
            else btn.classList.remove('active');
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
        const nsCount = (data.dns?.NS || []).length;
        if (data.domainStatus && data.domainStatus.active) {
            sumDomainDot.innerHTML = '<span class="status-dot dot-success"></span> Active';
            sumDomainStatusText.textContent = 'Active';
            sumDomainExp.textContent = `${nsCount} Nameservers resolved`;

            detDomStatus.textContent = 'Active / Healthy';
            detDomIp.textContent = primaryIp;
            detDomCdn.textContent = data.website?.cdn || 'Direct';
            detDomNs.textContent = (data.dns?.NS || []).join(', ') || 'None';
            detDomExp.textContent = data.domainStatus.expiryDate || 'N/A';
        } else {
            sumDomainDot.innerHTML = '<span class="status-dot dot-warning"></span> Inactive';
            sumDomainStatusText.textContent = 'Check NS';
            sumDomainExp.textContent = 'No active nameservers';

            detDomStatus.textContent = 'Inactive / Issue';
            detDomIp.textContent = 'None';
            detDomCdn.textContent = 'None';
            detDomNs.textContent = 'None';
            detDomExp.textContent = 'N/A';
        }
    }

    function renderSecurityAndInfra(data) {
        const isHttps = data.website?.isHttps;
        const hasSsl = !!data.ssl;
        const emailSec = data.security?.email || {};
        const headersSec = data.security?.headers || {};

        let emailStatusText = '<span class="status-indicator"><span class="status-dot dot-success"></span> Configured</span>';
        if (emailSec.status === 'attention') emailStatusText = '<span class="status-indicator"><span class="status-dot dot-warning"></span> Attention Needed</span>';
        if (emailSec.status === 'missing') emailStatusText = '<span class="status-indicator"><span class="status-dot dot-danger"></span> Missing SPF/DMARC</span>';

        let headerStatusText = `<span class="status-indicator"><span class="status-dot dot-success"></span> Score ${headersSec.score}/4</span>`;
        if ((headersSec.score || 0) < 2) headerStatusText = '<span class="status-indicator"><span class="status-dot dot-warning"></span> Low Score</span>';

        securityChecklist.innerHTML = `
            <div class="check-item">
                <span>HTTPS Encryption</span>
                <span class="status-indicator"><span class="status-dot ${isHttps ? 'dot-success' : 'dot-danger'}"></span> ${isHttps ? 'Active' : 'Insecure'}</span>
            </div>
            <div class="check-item">
                <span>SSL Certificate</span>
                <span class="status-indicator"><span class="status-dot ${hasSsl ? 'dot-success' : 'dot-danger'}"></span> ${hasSsl ? 'Valid' : 'Missing'}</span>
            </div>
            <div class="check-item">
                <span>Email Security (SPF/DMARC)</span>
                ${emailStatusText}
            </div>
            <div class="check-item">
                <span>Security Headers</span>
                ${headerStatusText}
            </div>
            <div class="check-item">
                <span>Website Reachability</span>
                <span class="status-indicator"><span class="status-dot ${data.website?.reachable ? 'dot-success' : 'dot-danger'}"></span> ${data.website?.reachable ? 'Reachable' : 'Unreachable'}</span>
            </div>
        `;

        hostingInfoList.innerHTML = `
            <div class="info-item">
                <span class="info-item-label">Web Server</span>
                <span class="info-item-value">${data.website?.server || 'Undisclosed'}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">CDN / Proxy Provider</span>
                <span class="info-item-value">${data.website?.cdn || 'Direct'}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">Resolved IPv4</span>
                <span class="info-item-value">${(data.network?.resolvedIpv4 || []).join(', ') || 'None'}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">Primary Nameservers</span>
                <span class="info-item-value">${(data.dns?.NS || []).join(', ') || 'None'}</span>
            </div>
            <div class="info-item">
                <span class="info-item-label">Response Time</span>
                <span class="info-item-value">${data.website?.responseTimeMs || '--'} ms</span>
            </div>
        `;
    }

    async function fetchDnsPropagation(domain, recordType) {
        currentDnsValue.textContent = 'Querying...';
        propMatchCount.textContent = 'Querying resolvers...';
        propPercentageBadge.textContent = '0%';
        propExplanation.textContent = 'Checking DNS propagation across global locations...';
        propProgressFill.style.width = '20%';

        // Professional loading state with placeholder rows
        propTableBody.innerHTML = `
            <tr><td>Mountain View, US</td><td>Google Public DNS</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
            <tr><td>Ashburn, US</td><td>Cloudflare DNS</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
            <tr><td>London, UK</td><td>OpenDNS UK Node</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
            <tr><td>Frankfurt, DE</td><td>Quad9 EU Central</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
            <tr><td>Mumbai, IN</td><td>Google India Node</td><td><code>Checking...</code></td><td class="text-right"><span class="status-indicator"><span class="status-dot dot-neutral"></span> Checking</span></td></tr>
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
        propMatchCount.textContent = data.summaryText || `${data.matchingCount} of ${data.totalTested} locations matching`;
        propPercentageBadge.textContent = `${data.percentage}%`;
        propExplanation.textContent = data.explanationText || 'DNS propagation check completed.';
        propProgressFill.style.width = `${data.percentage}%`;

        if (!data.resolvers || data.resolvers.length === 0) {
            propTableBody.innerHTML = '<tr><td colspan="4" class="text-center">No resolver response received.</td></tr>';
            techDetailsBody.innerHTML = '<tr><td colspan="4" class="text-center">No query detail.</td></tr>';
            return;
        }

        const primary = data.primaryValue;

        // Render main resolver table
        propTableBody.innerHTML = data.resolvers.map(r => {
            let returnedVal = 'No Record';
            if (r.values && r.values.length > 0) {
                returnedVal = r.values.join(', ');
            }

            let statusText = '<span class="status-indicator"><span class="status-dot dot-success"></span> Match</span>';
            if (r.status === 'failed') {
                statusText = '<span class="status-indicator"><span class="status-dot dot-danger"></span> Failed</span>';
            } else if (r.status === 'empty' || primary === 'No record found') {
                statusText = '<span class="status-indicator"><span class="status-dot dot-warning"></span> No Record</span>';
            } else if (primary && !r.values.includes(primary)) {
                statusText = '<span class="status-indicator"><span class="status-dot dot-warning"></span> Different</span>';
            }

            return `
                <tr>
                    <td>${r.city}</td>
                    <td><strong>${r.provider}</strong></td>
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
});
