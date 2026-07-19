/* ==========================================================================
   AEGISPATH - ATTACK SIMULATION ENGINE (simulator.js)
   ========================================================================== */

const simulator = {
    state: null,
    sourceId: '',
    targetId: '',
    easiestPath: null,
    compromiseProb: 0,
    simTimer: null,

    // Refreshes options inside simulator selectors
    refreshOptions(state) {
        this.state = state;
        
        const sourceSelect = document.getElementById('sim-source');
        const targetSelect = document.getElementById('sim-target');
        const btnRunSim = document.getElementById('btn-run-sim');
        const probDisplay = document.getElementById('sim-probability-display');
        
        if (!sourceSelect || !targetSelect) return;

        // Remember selections
        const prevSource = sourceSelect.value;
        const prevTarget = targetSelect.value;

        // Clear choices
        sourceSelect.innerHTML = '<option value="">-- Select Attacker Node --</option>';
        targetSelect.innerHTML = '<option value="">-- Select Target Database/Storage --</option>';

        // Filter and add option tags
        state.nodes.forEach(node => {
            if (node.type === 'attacker') {
                const opt = document.createElement('option');
                opt.value = node.id;
                opt.textContent = node.name;
                if (node.id === prevSource) opt.selected = true;
                sourceSelect.appendChild(opt);
            } else if (node.type === 'database' || node.type === 'storage' || node.type === 'external') {
                const opt = document.createElement('option');
                opt.value = node.id;
                opt.textContent = `${node.name} (${node.type.toUpperCase()})`;
                if (node.id === prevTarget) opt.selected = true;
                targetSelect.appendChild(opt);
            }
        });

        this.sourceId = sourceSelect.value;
        this.targetId = targetSelect.value;

        // If selection is valid, compute path probability
        if (this.sourceId && this.targetId) {
            const result = this.calculateAttackVector();
            if (result && result.path && result.path.length > 0) {
                this.easiestPath = result.path;
                this.compromiseProb = Math.round(result.probability * 100);
                
                // Show probability results
                probDisplay.classList.remove('hidden');
                document.getElementById('sim-prob-percentage').textContent = `${this.compromiseProb}%`;
                
                const fill = document.getElementById('sim-prob-fill');
                fill.style.width = `${this.compromiseProb}%`;
                
                // Adjust colors and badge
                const badge = document.getElementById('sim-risk-badge');
                badge.className = 'risk-badge'; // reset
                
                if (this.compromiseProb >= 70) {
                    fill.style.backgroundColor = 'var(--danger)';
                    badge.classList.add('risk-badge', 'risk-high');
                    badge.textContent = 'HIGH RISK';
                } else if (this.compromiseProb >= 30) {
                    fill.style.backgroundColor = 'var(--warning)';
                    badge.classList.add('risk-badge', 'risk-med');
                    badge.textContent = 'ELEVATED RISK';
                } else {
                    fill.style.backgroundColor = 'var(--success)';
                    badge.classList.add('risk-badge', 'risk-low');
                    badge.textContent = 'SECURE';
                }

                if (!state.simActive) {
                    btnRunSim.removeAttribute('disabled');
                }
            } else {
                // Easiest path is null (isolated graph)
                probDisplay.classList.add('hidden');
                btnRunSim.setAttribute('disabled', 'true');
                this.easiestPath = null;
                this.compromiseProb = 0;
            }
        } else {
            probDisplay.classList.add('hidden');
            btnRunSim.setAttribute('disabled', 'true');
            this.easiestPath = null;
            this.compromiseProb = 0;
        }
    },

    // Graph Pathfinding & Risk Scoring
    calculateAttackVector() {
        const source = this.sourceId;
        const target = this.targetId;
        if (!source || !target) return null;

        const paths = [];
        this.findPathsDFS(source, target, new Set(), [], paths);

        if (paths.length === 0) return null;

        // Evaluate compromise probability for each path
        let bestPath = null;
        let highestProb = -1;

        paths.forEach(path => {
            const prob = this.evaluatePathRisk(path);
            if (prob > highestProb) {
                highestProb = prob;
                bestPath = path;
            }
        });

        return {
            path: bestPath,
            probability: highestProb
        };
    },

    // Depth-First Search for path finding
    findPathsDFS(current, target, visited, path, results) {
        visited.add(current);
        path.push(current);

        if (current === target) {
            results.push([...path]);
        } else {
            // Outgoing edges
            const outgoingEdges = this.state.edges.filter(e => e.from === current);
            outgoingEdges.forEach(edge => {
                const neighbor = edge.to;
                if (!visited.has(neighbor)) {
                    this.findPathsDFS(neighbor, target, visited, path, results);
                }
            });
        }

        path.pop();
        visited.delete(current);
    },

    // Evaluates probability of compromise along a single path array
    evaluatePathRisk(path) {
        let overallSuccess = 1.0;

        for (let i = 0; i < path.length - 1; i++) {
            const fromId = path[i];
            const toId = path[i+1];
            
            // Find edge connection
            const edge = this.state.edges.find(e => e.from === fromId && e.to === toId);
            const toNode = this.state.nodes.find(n => n.id === toId);
            if (!edge || !toNode) return 0;

            let stepSuccess = 0.95; // base compromise success rate per hop (no system is 100% secure)

            // 1. Evaluate Edge Controls
            if (edge.protocol === 'HTTPS') {
                stepSuccess -= 0.15; // SSL/TLS encryption reduces eavesdropping/MITM tampering
            }
            if (edge.auth !== 'None') {
                stepSuccess -= 0.20; // Flow auth required (Token sniffing or brute force required)
            }

            // 2. Evaluate Node Controls
            const controls = toNode.securityControls;
            
            if (controls.auth) {
                stepSuccess -= 0.25; // Attacker must bypass authentication checks
            }
            if (controls.sanitization) {
                stepSuccess -= 0.25; // Input filtering stops automated script injections
            }
            if (controls.firewall) {
                stepSuccess -= 0.20; // Network firewalls isolate ports and restrict raw probing
            }
            if (controls.rateLimiting) {
                stepSuccess -= 0.10; // rate limit blocks automated scans and fast brute forcing
            }
            if (controls.encryption && i === path.length - 2) {
                // If destination is the target DB, encryption at rest blocks full data compromise
                stepSuccess -= 0.15;
            }

            // 3. Vulnerability boost
            if (toNode.vulnerable) {
                stepSuccess += 0.35; // CVE exploits make hacking extremely trivial
            }

            // Clamp step success rate
            stepSuccess = Math.max(0.05, Math.min(stepSuccess, 0.95));
            
            // Chain probability
            overallSuccess *= stepSuccess;
        }

        return overallSuccess;
    },

    // Run Exploit Simulation
    runSimulation() {
        if (!this.easiestPath) return;

        const path = this.easiestPath;
        const state = this.state;
        
        state.simActive = true;
        state.simActivePaths = [path[0]]; // Start with attacker highlighted
        
        // Disable interactive elements
        document.getElementById('btn-run-sim').setAttribute('disabled', 'true');
        document.getElementById('btn-load-demo').setAttribute('disabled', 'true');
        document.getElementById('btn-load-cloud').setAttribute('disabled', 'true');
        document.getElementById('btn-clear').setAttribute('disabled', 'true');
        document.getElementById('sim-source').setAttribute('disabled', 'true');
        document.getElementById('sim-target').setAttribute('disabled', 'true');
        
        if (window.updateSystem) window.updateSystem();

        // Clear Hacker Console logs
        const term = document.getElementById('terminal');
        term.innerHTML = '';
        
        // Pre-compile steps log list
        const logSteps = [];
        
        logSteps.push({
            text: `[INIT] Starting campaign from external malicious source '${state.nodes.find(n => n.id === path[0]).name}'...`,
            type: 'prompt',
            paths: [path[0]]
        });

        logSteps.push({
            text: `[RECON] Scoping path to crown jewel database '${state.nodes.find(n => n.id === path[path.length - 1]).name}'...`,
            type: 'info',
            paths: [path[0]]
        });

        let currentActivePaths = [path[0]];
        let isBlocked = false;

        // Loop nodes
        for (let i = 0; i < path.length - 1; i++) {
            if (isBlocked) break;

            const fromNode = state.nodes.find(n => n.id === path[i]);
            const toNode = state.nodes.find(n => n.id === path[i+1]);
            const edge = state.edges.find(e => e.from === path[i] && e.to === path[i+1]);
            
            currentActivePaths.push(edge.id);
            currentActivePaths.push(toNode.id);

            const nextPaths = [...currentActivePaths];

            // Hop Connection Scan
            logSteps.push({
                text: `[PORT SCAN] Probing route from '${fromNode.name}' to '${toNode.name}' via protocol ${edge.protocol}...`,
                type: 'info',
                paths: nextPaths
            });

            // Transport protocol security analysis
            if (edge.protocol === 'HTTP' || edge.protocol === 'TCP') {
                logSteps.push({
                    text: `[EXPLOIT] Protocol is UNENCRYPTED (${edge.protocol}). MITM sniffers launched. Monitoring clear text packets...`,
                    type: 'danger',
                    paths: nextPaths
                });
            } else {
                logSteps.push({
                    text: `[SECURE] Protocol is ENCRYPTED (${edge.protocol}). Transport layer TLS 1.3 handshake enforced. Packets secured against sniffing.`,
                    type: 'success',
                    paths: nextPaths
                });
            }

            // Connection authentication check
            if (edge.auth !== 'None') {
                logSteps.push({
                    text: `[SECURE] Connection requires authentication: ${edge.auth.replace('_', ' ')}. Validating signature headers...`,
                    type: 'info',
                    paths: nextPaths
                });
                
                if (edge.protocol === 'HTTP') {
                    logSteps.push({
                        text: `[EXPLOIT] Bypassed authorization! intercepted API credentials from unencrypted HTTP headers.`,
                        type: 'danger',
                        paths: nextPaths
                    });
                } else if (!fromNode.securityControls.auth && toNode.securityControls.auth) {
                    // require JWT but source didn't authenticate
                    logSteps.push({
                        text: `[BLOCKED] Handshake failed! Missing credentials on connection. Remote endpoint rejected request.`,
                        type: 'danger',
                        paths: nextPaths
                    });
                    isBlocked = true;
                    break;
                }
            }

            // Firewall / WAF Check
            if (toNode.securityControls.firewall) {
                logSteps.push({
                    text: `[SECURE] WAF / Firewall active on '${toNode.name}'. Intercepting raw request payloads.`,
                    type: 'info',
                    paths: nextPaths
                });
                if (toNode.vulnerable) {
                    logSteps.push({
                        text: `[EXPLOIT] Firewall bypassed! Exploited CVE vulnerability in underlying container library.`,
                        type: 'danger',
                        paths: nextPaths
                    });
                } else {
                    logSteps.push({
                        text: `[INFO] Attempting firewall signature evasion using double URL encoding... Bypassed.`,
                        type: 'info',
                        paths: nextPaths
                    });
                }
            }

            // Target Authentication Checks
            if (toNode.securityControls.auth) {
                logSteps.push({
                    text: `[SECURE] Service '${toNode.name}' requires user authentication. Checking credentials database...`,
                    type: 'info',
                    paths: nextPaths
                });
                
                if (toNode.vulnerable) {
                    logSteps.push({
                        text: `[EXPLOIT] Authentication bypassed via SQL Injection / authentication bypass vulnerability.`,
                        type: 'danger',
                        paths: nextPaths
                    });
                } else if (edge.auth === 'None') {
                    logSteps.push({
                        text: `[BLOCKED] Authentication failed. Missing session JWT token. Connection closed by server.`,
                        type: 'danger',
                        paths: nextPaths
                    });
                    isBlocked = true;
                    break;
                } else {
                    logSteps.push({
                        text: `[EXPLOIT] Session token validated. Logged into service context.`,
                        type: 'success',
                        paths: nextPaths
                    });
                }
            }

            // Vulnerability exploitation (if CVE active)
            if (toNode.vulnerable) {
                logSteps.push({
                    text: `[EXPLOIT] Exploiting active CVE vulnerability on '${toNode.name}'...`,
                    type: 'danger',
                    paths: nextPaths
                });
                logSteps.push({
                    text: `[SUCCESS] Buffer overflow succeeded. Executed shellcode payload. Spawned root listener daemon on port 4444.`,
                    type: 'danger',
                    paths: nextPaths
                });
            }

            // SQL Input Sanitization
            if (toNode.type === 'database') {
                logSteps.push({
                    text: `[EXPLOIT] Attempting SQL Injection exploitation...`,
                    type: 'info',
                    paths: nextPaths
                });
                
                if (toNode.securityControls.sanitization === false) {
                    logSteps.push({
                        text: `[EXPLOIT] SQL Injection SUCCEEDED! Database has input sanitization disabled. Raw statement executed: ' UNION SELECT null, username, password_hash FROM customer_accounts --`,
                        type: 'danger',
                        paths: nextPaths
                    });
                } else {
                    logSteps.push({
                        text: `[BLOCKED] SQL Injection failed. Parameterized query controls blocked raw database command execution. SQL sanitization filter active.`,
                        type: 'success',
                        paths: nextPaths
                    });
                    isBlocked = true;
                    break;
                }
            }
        }

        // Final Outcome Calculation
        if (!isBlocked) {
            const crownJewel = state.nodes.find(n => n.id === path[path.length - 1]);
            
            logSteps.push({
                text: `[SUCCESS] Reached target crown jewel: '${crownJewel.name}'. Extracting data clusters...`,
                type: 'danger',
                paths: currentActivePaths
            });

            if (crownJewel.securityControls.encryption) {
                logSteps.push({
                    text: `[SECURE] Storage AES-256 encryption active. Exfiltrated data is ENCRYPTED. Raw hex dump extracted but unreadable without KMS keys.`,
                    type: 'warning',
                    paths: currentActivePaths
                });
                logSteps.push({
                    text: `[CAMPAIGN COMPLETE] Attack route compromised target database successfully, but exfiltrated logs remain ciphered. Security posture mitigated breach severity.`,
                    type: 'success',
                    paths: currentActivePaths
                });
            } else {
                logSteps.push({
                    text: `[DANGER] Storage encryption is DISABLED. Data stored in clear text!`,
                    type: 'danger',
                    paths: currentActivePaths
                });
                logSteps.push({
                    text: `[CAMPAIGN COMPLETE] CRITICAL BREACH! Successfully exfiltrated sensitive Customer records in PLAIN TEXT. Total exposure.`,
                    type: 'danger',
                    paths: currentActivePaths
                });
            }
        } else {
            logSteps.push({
                text: `[CAMPAIGN FAILED] Cyber attack campaign BLOCKED by active defense controls. Perimeter defended successfully.`,
                type: 'success',
                paths: currentActivePaths
            });
        }

        // Run animated logs playback
        this.playbackLogs(logSteps, 0);
    },

    // Recursive timeline playback with timers
    playbackLogs(steps, index) {
        if (index >= steps.length) {
            // Re-enable UI
            document.getElementById('btn-run-sim').removeAttribute('disabled');
            document.getElementById('btn-load-demo').removeAttribute('disabled');
            document.getElementById('btn-load-cloud').removeAttribute('disabled');
            document.getElementById('btn-clear').removeAttribute('disabled');
            document.getElementById('sim-source').removeAttribute('disabled');
            document.getElementById('sim-target').removeAttribute('disabled');
            
            this.state.simActive = false; // complete simulation pulse overlay
            // Keep paths highlighted for review
            return;
        }

        const step = steps[index];
        
        // Highlight active elements on canvas
        this.state.simActivePaths = step.paths;
        if (window.renderWorkspace) window.renderWorkspace();

        // Print line to log terminal
        this.logToTerminal(step.text, step.type);

        // Queue next line
        this.simTimer = setTimeout(() => {
            this.playbackLogs(steps, index + 1);
        }, 1100);
    },

    // Appends a line to the hacker terminal body
    logToTerminal(text, type = 'info') {
        const term = document.getElementById('terminal');
        if (!term) return;

        const line = document.createElement('div');
        line.setAttribute('class', `term-line ${type}`);
        
        if (type === 'prompt') {
            line.classList.add('prompt');
        }

        line.textContent = text;
        term.appendChild(line);

        // Auto-scroll terminal container
        term.scrollTop = term.scrollHeight;
    },

    reset() {
        if (this.simTimer) {
            clearTimeout(this.simTimer);
        }
        
        const term = document.getElementById('terminal');
        if (term) {
            term.innerHTML = '<div class="term-line prompt">System idle. Select Attacker source and Target, then press Start.</div>';
        }
        
        const probDisplay = document.getElementById('sim-probability-display');
        if (probDisplay) probDisplay.classList.add('hidden');
        
        const btnRunSim = document.getElementById('btn-run-sim');
        if (btnRunSim) btnRunSim.setAttribute('disabled', 'true');
    }
};

// Bind UI triggers on startup
document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('sim-source').addEventListener('change', () => {
        if (window.updateSystem) window.updateSystem();
    });
    
    document.getElementById('sim-target').addEventListener('change', () => {
        if (window.updateSystem) window.updateSystem();
    });

    document.getElementById('btn-run-sim').addEventListener('click', () => {
        simulator.runSimulation();
    });

    document.getElementById('btn-clear-terminal').addEventListener('click', () => {
        simulator.reset();
    });
});

// Expose simulator globally
window.simulator = simulator;
