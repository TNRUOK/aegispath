/* ==========================================================================
   AEGISPATH - STRIDE THREAT DETECTION ENGINE (threatEngine.js)
   ========================================================================== */

const threatEngine = {
    // Current generated threat list
    activeThreats: [],

    // Analyzes the current workspace state and generates STRIDE threats
    analyzeWorkspace(state) {
        this.activeThreats = [];

        // 1. Evaluate Node Rules
        state.nodes.forEach(node => {
            // Elevation of Privilege: Known active CVE
            if (node.vulnerable) {
                this.activeThreats.push({
                    id: `threat_vuln_${node.id}`,
                    nodeId: node.id,
                    type: 'Elevation of Privilege',
                    severity: 'High',
                    title: 'Active Component Vulnerability (CVE Exploit)',
                    description: `The component '${node.name}' has known, unpatched software vulnerabilities (CVEs). Attackers can exploit this to execute remote code or compromise the component's runtime security.`,
                    mitigation: 'Apply software patches or upgrade the underlying container/library version.',
                    action: () => {
                        node.vulnerable = false;
                    }
                });
            }

            // Spoofing: Missing Authentication on Gateway, API, or Storage
            if (node.securityControls.auth === false) {
                this.activeThreats.push({
                    id: `threat_auth_${node.id}`,
                    nodeId: node.id,
                    type: 'Spoofing',
                    severity: 'High',
                    title: 'Missing Authentication Control',
                    description: `The service '${node.name}' does not verify incoming user identities. Attackers can forge user requests, spoof authorization headers, or access restricted endpoints.`,
                    mitigation: 'Enable robust session validation or signature checks (JWT authentication or API keys).',
                    action: () => {
                        node.securityControls.auth = true;
                    }
                });
            }

            // Tampering: Missing Input Sanitization on Database/API
            if (node.securityControls.sanitization === false) {
                const title = node.type === 'database' ? 'Vulnerable to SQL Injection (SQLi)' : 'Missing Input Validation';
                const desc = node.type === 'database'
                    ? `The database '${node.name}' does not validate incoming SQL parameters. An attacker can inject malicious database statements to bypass queries, drop tables, or read sensitive data.`
                    : `The service '${node.name}' does not validate incoming payloads, which may lead to cross-site scripting (XSS), command injection, or path traversal.`;
                    
                this.activeThreats.push({
                    id: `threat_sanitize_${node.id}`,
                    nodeId: node.id,
                    type: 'Tampering',
                    severity: 'High',
                    title: title,
                    description: desc,
                    mitigation: 'Enforce strict input validation, sanitize query inputs, or employ parameterized queries/ORMs.',
                    action: () => {
                        node.securityControls.sanitization = true;
                    }
                });
            }

            // Repudiation: Missing Logging on storage/compute resources
            if (node.securityControls.logging === false) {
                this.activeThreats.push({
                    id: `threat_log_${node.id}`,
                    nodeId: node.id,
                    type: 'Repudiation',
                    severity: 'Medium',
                    title: 'Audit Logging Disabled',
                    description: `The resource '${node.name}' is missing security audit trails. If an intrusion occurs, operators cannot track historical actions, identify compromised records, or conduct forensics.`,
                    mitigation: 'Implement centralized structured logging (send logs to a secure SIEM or CloudWatch/Stackdriver).',
                    action: () => {
                        node.securityControls.logging = true;
                    }
                });
            }

            // Information Disclosure: Unencrypted Data Store
            if (node.securityControls.encryption === false) {
                this.activeThreats.push({
                    id: `threat_encrypt_${node.id}`,
                    nodeId: node.id,
                    type: 'Information Disclosure',
                    severity: 'Medium',
                    title: 'Unencrypted Storage at Rest',
                    description: `Sensitive customer data or parameters inside '${node.name}' are stored in plain text. A physical drive breach or read-only credential leak compromises all data immediately.`,
                    mitigation: 'Configure disk-level or database column-level encryption (AES-256).',
                    action: () => {
                        node.securityControls.encryption = true;
                    }
                });
            }

            // Denial of Service: Missing Rate Limiting
            if (node.securityControls.rateLimiting === false) {
                this.activeThreats.push({
                    id: `threat_ratelimit_${node.id}`,
                    nodeId: node.id,
                    type: 'Denial of Service',
                    severity: 'Low',
                    title: 'Missing API Rate Limiting',
                    description: `The entrypoint service '${node.name}' does not throttle traffic. It is highly susceptible to brute-force attacks, DDoS flooding, and API scraping scripts.`,
                    mitigation: 'Configure rate limiting filters (e.g., maximum 100 requests per minute per IP address).',
                    action: () => {
                        node.securityControls.rateLimiting = true;
                    }
                });
            }
        });

        // 2. Evaluate Connection Rules
        state.edges.forEach(edge => {
            const fromNode = state.nodes.find(n => n.id === edge.from);
            const toNode = state.nodes.find(n => n.id === edge.to);
            if (!fromNode || !toNode) return;

            // Tampering & Information Disclosure: Unencrypted Transit (HTTP/TCP)
            if (edge.protocol === 'HTTP' || edge.protocol === 'TCP') {
                this.activeThreats.push({
                    id: `threat_transit_${edge.id}`,
                    edgeId: edge.id,
                    type: 'Information Disclosure',
                    severity: 'High',
                    title: 'Unencrypted Data Flow in Transit',
                    description: `Data transmitted from '${fromNode.name}' to '${toNode.name}' uses the unencrypted '${edge.protocol}' protocol. Attackers in the middle (MITM) can read API keys, payloads, and passwords.`,
                    mitigation: 'Upgrade connection transport to secure layers (use HTTPS or configure SSL/TLS certificates).',
                    action: () => {
                        edge.protocol = 'HTTPS';
                    }
                });
            }

            // Spoofing: Unauthenticated Data flow destination
            if (edge.auth === 'None' && (toNode.type === 'api' || toNode.type === 'storage' || toNode.type === 'external')) {
                this.activeThreats.push({
                    id: `threat_edge_auth_${edge.id}`,
                    edgeId: edge.id,
                    type: 'Spoofing',
                    severity: 'Medium',
                    title: 'Unauthenticated API Call / Data Flow',
                    description: `The data flow connection to '${toNode.name}' is unauthenticated. Anyone reaching this pipeline can execute commands without credentials.`,
                    mitigation: 'Configure authorization credentials for this specific connection flow.',
                    action: () => {
                        edge.auth = toNode.type === 'external' ? 'API_Key' : 'JWT';
                    }
                });
            }

            // Elevation of Privilege: Direct database access from client
            if ((fromNode.type === 'attacker' || fromNode.type === 'user') && 
                (toNode.type === 'database' || toNode.type === 'storage')) {
                this.activeThreats.push({
                    id: `threat_direct_db_${edge.id}`,
                    edgeId: edge.id,
                    type: 'Elevation of Privilege',
                    severity: 'High',
                    title: 'Direct Client Database Access Route',
                    description: `An untrusted client node ('${fromNode.name}') is connected directly to a storage layer ('${toNode.name}') bypassing application server middleware validation. This exposes raw SQL/Storage ports to the Internet.`,
                    mitigation: 'Delete this connection and route requests through a Frontend Client and API Gateway instead.',
                    action: null // user has to delete the edge on canvas manually
                });
            }
        });

        // 3. Compute Metrics and Posture Score
        this.updateMetrics();
        this.renderThreats();
    },

    // Updates the global risk score and severity numbers in the DOM
    updateMetrics() {
        let score = 100;
        let highCount = 0;
        let medCount = 0;
        let lowCount = 0;

        this.activeThreats.forEach(t => {
            if (t.severity === 'High') {
                score -= 15;
                highCount++;
            } else if (t.severity === 'Medium') {
                score -= 8;
                medCount++;
            } else if (t.severity === 'Low') {
                score -= 3;
                lowCount++;
            }
        });

        // Clamp security score
        score = Math.max(0, Math.min(score, 100));

        // Update DOM elements
        const scoreEl = document.getElementById('security-score');
        const scoreFillEl = document.getElementById('score-fill');
        const countHighEl = document.getElementById('count-high');
        const countMediumEl = document.getElementById('count-medium');
        const countLowEl = document.getElementById('count-low');
        const threatCountEl = document.getElementById('threat-count');

        if (scoreEl) scoreEl.textContent = `${score}%`;
        if (threatCountEl) threatCountEl.textContent = this.activeThreats.length;
        if (countHighEl) countHighEl.textContent = highCount;
        if (countMediumEl) countMediumEl.textContent = medCount;
        if (countLowEl) countLowEl.textContent = lowCount;

        // Circular dial stroke dash-array styling (circumference of radius 15.9155 is 100)
        if (scoreFillEl) {
            scoreFillEl.setAttribute('stroke-dasharray', `${score}, 100`);
            
            // Adjust dial color based on score
            if (score >= 80) {
                scoreFillEl.style.stroke = 'var(--success)';
            } else if (score >= 50) {
                scoreFillEl.style.stroke = 'var(--warning)';
            } else {
                scoreFillEl.style.stroke = 'var(--danger)';
            }
        }
    },

    // Renders the threat card items in the sidebar list panel
    renderThreats() {
        const listEl = document.getElementById('threats-list');
        if (!listEl) return;

        if (this.activeThreats.length === 0) {
            listEl.innerHTML = `
                <div class="threat-empty-state">
                    <i class="fa-solid fa-circle-check safe-icon"></i>
                    <h4>Architecture is Safe</h4>
                    <p>No threats identified. The threat modeling engine evaluates data flows and components in real time.</p>
                </div>
            `;
            return;
        }

        listEl.innerHTML = '';
        
        // Sort threats: High -> Medium -> Low
        const sortedThreats = [...this.activeThreats].sort((a, b) => {
            const severityWeight = { High: 3, Medium: 2, Low: 1 };
            return severityWeight[b.severity] - severityWeight[a.severity];
        });

        sortedThreats.forEach(threat => {
            const card = document.createElement('div');
            const severityClass = threat.severity.toLowerCase() + '-risk';
            card.setAttribute('class', `threat-card ${severityClass}`);
            card.setAttribute('data-id', threat.id);
            
            // Highlight target element on click
            card.addEventListener('click', () => {
                const targetId = threat.nodeId || threat.edgeId;
                const targetType = threat.nodeId ? 'node' : 'edge';
                if (window.selectElement) {
                    window.selectElement(targetId, targetType);
                    
                    // Flash effect on the graphical element
                    const el = document.getElementById(targetId);
                    if (el) {
                        el.style.transition = 'all 0.15s';
                        el.style.opacity = '0.3';
                        setTimeout(() => el.style.opacity = '1.0', 150);
                        setTimeout(() => el.style.opacity = '0.3', 300);
                        setTimeout(() => el.style.opacity = '1.0', 450);
                    }
                }
            });

            let actionButtonHtml = '';
            if (threat.action) {
                actionButtonHtml = `
                    <button class="btn btn-primary btn-full btn-mitigate" style="padding: 6px 12px; font-size: 10px;">
                        <i class="fa-solid fa-screwdriver-wrench"></i> Apply Mitigation
                    </button>
                `;
            } else {
                actionButtonHtml = `
                    <div style="font-size: 10px; color: var(--color-text-muted); font-style: italic; text-align: center; border: 1px dashed var(--border-color); padding: 6px; border-radius: 6px;">
                        <i class="fa-solid fa-circle-info"></i> Requires manual architecture redesign
                    </div>
                `;
            }

            card.innerHTML = `
                <div class="threat-card-header">
                    <span class="threat-type-badge">${threat.type}</span>
                    <span class="threat-severity">${threat.severity}</span>
                </div>
                <h4 class="threat-title">${threat.title}</h4>
                <p class="threat-desc">${threat.description}</p>
                <div class="threat-mitigation">
                    <strong>Recommended Defense</strong>
                    <p>${threat.mitigation}</p>
                </div>
                ${actionButtonHtml}
            `;

            // Bind click handler for Apply Mitigation button
            if (threat.action) {
                const btn = card.querySelector('.btn-mitigate');
                btn.addEventListener('click', (e) => {
                    e.stopPropagation(); // prevent card selection trigger
                    
                    // Run the mitigation logic code block
                    threat.action();
                    
                    // Run system pipeline re-eval and update UI
                    if (window.updateSystem) {
                        window.updateSystem();
                        
                        // Reselect the element to show the updated checklist
                        const targetId = threat.nodeId || threat.edgeId;
                        const targetType = threat.nodeId ? 'node' : 'edge';
                        window.selectElement(targetId, targetType);
                    }
                });
            }

            listEl.appendChild(card);
        });
    }
};

// Expose threatEngine globally
window.threatEngine = threatEngine;
