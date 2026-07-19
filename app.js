/* ==========================================================================
   AEGISPATH - WORKSPACE & CANVAS CONTROLLER (app.js)
   ========================================================================== */

// --- Global Application State ---
const state = {
    nodes: [],
    edges: [],
    selectedId: null,
    selectedType: null, // 'node' or 'edge'
    scale: 1.0,
    pan: { x: 0, y: 0 },
    isDraggingNode: false,
    draggedNodeId: null,
    dragOffset: { x: 0, y: 0 },
    isDrawingLink: false,
    linkSourceNodeId: null,
    isPanning: false,
    panStart: { x: 0, y: 0 },
    tempLineStart: { x: 0, y: 0 },
    simActive: false,
    simActivePaths: [] // active edges and nodes in current simulation
};

// --- DOM Elements ---
const workspace = document.getElementById('workspace');
const edgesGroup = document.getElementById('edges-group');
const nodesGroup = document.getElementById('nodes-group');
const tempLine = document.getElementById('temp-line');
const canvasContainer = document.getElementById('canvas-container');

// Forms & Panels
const configEmpty = document.getElementById('config-panel-empty');
const configNodeForm = document.getElementById('config-panel-node');
const configEdgeForm = document.getElementById('config-panel-edge');

// Score and Stats
const securityScoreEl = document.getElementById('security-score');
const scoreFillEl = document.getElementById('score-fill');
const countHighEl = document.getElementById('count-high');
const countMediumEl = document.getElementById('count-medium');
const countLowEl = document.getElementById('count-low');
const threatCountEl = document.getElementById('threat-count');

// --- Component Configurations ---
const NODE_WIDTH = 140;
const NODE_HEIGHT = 70;

const NODE_TYPES = {
    attacker: { label: 'Attacker', icon: '\uf21b', controls: [] },
    user: { label: 'End User', icon: '\uf007', controls: [] },
    frontend: { label: 'Frontend SPA', icon: '\uf5fc', controls: ['rateLimiting', 'logging', 'firewall'] },
    gateway: { label: 'API Gateway', icon: '\uf637', controls: ['auth', 'rateLimiting', 'logging', 'firewall'] },
    api: { label: 'Backend API', icon: '\uf233', controls: ['auth', 'sanitization', 'rateLimiting', 'logging'] },
    database: { label: 'SQL Database', icon: '\uf1c0', controls: ['sanitization', 'logging', 'encryption'] },
    storage: { label: 'Cloud Storage', icon: '\uf49e', controls: ['auth', 'logging', 'encryption'] },
    external: { label: 'External API', icon: '\uf12e', controls: ['auth'] }
};

const CONTROL_DOM_MAP = {
    auth: 'config-node-auth',
    sanitization: 'config-node-sanitization',
    rateLimiting: 'config-node-rate-limiting',
    logging: 'config-node-logging',
    encryption: 'config-node-encryption',
    firewall: 'config-node-firewall'
};

// --- Init Application ---
document.addEventListener('DOMContentLoaded', () => {
    setupCanvasEvents();
    setupToolboxEvents();
    setupConfigFormEvents();
    setupHeaderActions();
    setupTabs();
    
    // Load default template on start
    loadStandardTemplate();
});

// --- Pre-loaded Architecture Templates ---
function loadStandardTemplate() {
    clearWorkspace();
    
    const nodes = [
        createNodeObj('attacker', 'External Actor', 100, 240),
        createNodeObj('frontend', 'React Client', 320, 240),
        createNodeObj('api', 'Express Backend API', 560, 240),
        createNodeObj('database', 'Customer SQL DB', 800, 240)
    ];
    
    // Attacker is vulnerable to represent an active malicious starting state
    nodes[0].vulnerable = false; // it is the attacker, no vuln checkbox needed
    
    state.nodes = nodes;
    
    state.edges = [
        createEdgeObj(nodes[0].id, nodes[1].id, 'HTTP', 'None'),
        createEdgeObj(nodes[1].id, nodes[2].id, 'HTTP', 'None'),
        createEdgeObj(nodes[2].id, nodes[3].id, 'SQL', 'None')
    ];
    
    selectElement(null);
    updateSystem();
    centerCanvas(850, 400);
}

function loadCloudNativeTemplate() {
    clearWorkspace();
    
    const nodes = [
        createNodeObj('user', 'Client User', 80, 160),
        createNodeObj('attacker', 'External Actor', 80, 360),
        createNodeObj('gateway', 'API Gateway', 280, 260),
        createNodeObj('api', 'Product Microservice', 520, 160),
        createNodeObj('database', 'Product SQL DB', 760, 160),
        createNodeObj('storage', 'Sensitive S3 Bucket', 520, 320),
        createNodeObj('external', 'Stripe Payments API', 520, 480)
    ];
    
    state.nodes = nodes;
    
    state.edges = [
        createEdgeObj(nodes[0].id, nodes[2].id, 'HTTPS', 'None'),
        createEdgeObj(nodes[1].id, nodes[2].id, 'HTTP', 'None'),
        createEdgeObj(nodes[2].id, nodes[3].id, 'HTTPS', 'JWT'),
        createEdgeObj(nodes[3].id, nodes[4].id, 'SQL', 'None'),
        createEdgeObj(nodes[2].id, nodes[5].id, 'HTTPS', 'None'),
        createEdgeObj(nodes[2].id, nodes[6].id, 'HTTPS', 'API_Key')
    ];
    
    // Give some nodes starting security controls to make it realistic
    nodes[2].securityControls.firewall = true; // Gateway has firewall
    
    selectElement(null);
    updateSystem();
    centerCanvas(820, 520);
}

function clearWorkspace() {
    state.nodes = [];
    state.edges = [];
    state.selectedId = null;
    state.selectedType = null;
    state.simActive = false;
    state.simActivePaths = [];
    
    if (window.simulator) {
        window.simulator.reset();
    }
    
    selectElement(null);
    updateSystem();
}

// --- Node & Edge Factories ---
let idCounter = 1;
function getUniqueId() {
    return 'obj_' + Date.now() + '_' + (idCounter++);
}

function createNodeObj(type, name, x, y) {
    const controls = {};
    const allowed = NODE_TYPES[type].controls;
    allowed.forEach(c => {
        controls[c] = false; // default off
    });
    
    return {
        id: getUniqueId(),
        type,
        name: name || NODE_TYPES[type].label,
        x,
        y,
        securityControls: controls,
        vulnerable: false
    };
}

function createEdgeObj(from, to, protocol = 'HTTP', auth = 'None') {
    return {
        id: getUniqueId(),
        from,
        to,
        protocol,
        auth
    };
}

// --- SVG Rendering Engine ---
function renderWorkspace() {
    // Clear groups
    edgesGroup.innerHTML = '';
    nodesGroup.innerHTML = '';
    
    // 1. Render Edges (Paths)
    state.edges.forEach(edge => {
        const fromNode = state.nodes.find(n => n.id === edge.from);
        const toNode = state.nodes.find(n => n.id === edge.to);
        if (!fromNode || !toNode) return;
        
        // Calculate port positions
        const x1 = fromNode.x + NODE_WIDTH;
        const y1 = fromNode.y + NODE_HEIGHT / 2;
        const x2 = toNode.x;
        const y2 = toNode.y + NODE_HEIGHT / 2;
        
        // Draw smooth bezier curve
        const dx = Math.max(Math.abs(x2 - x1) * 0.5, 40);
        const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
        
        const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        path.setAttribute('d', d);
        
        let edgeClass = 'connection-line';
        if (state.selectedId === edge.id && state.selectedType === 'edge') {
            edgeClass += ' selected';
        }
        if (state.simActive && state.simActivePaths.includes(edge.id)) {
            edgeClass += ' attack-active';
        }
        
        path.setAttribute('class', edgeClass);
        path.setAttribute('id', edge.id);
        
        // Click on connection to select
        path.addEventListener('mousedown', (e) => {
            e.stopPropagation();
            selectElement(edge.id, 'edge');
        });
        
        edgesGroup.appendChild(path);
        
        // Render dynamic protocol text label in center of connection
        const labelX = (x1 + x2) / 2;
        const labelY = (y1 + y2) / 2 - 8;
        
        const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        text.setAttribute('x', labelX);
        text.setAttribute('y', labelY);
        text.setAttribute('class', 'connection-label');
        text.setAttribute('text-anchor', 'middle');
        text.textContent = `${edge.protocol}${edge.auth !== 'None' ? ' (Auth)' : ''}`;
        
        edgesGroup.appendChild(text);
    });
    
    // 2. Render Nodes
    state.nodes.forEach(node => {
        const isSelected = state.selectedId === node.id && state.selectedType === 'node';
        const isCompromised = state.simActive && state.simActivePaths.includes(node.id) && node.type !== 'attacker';
        const isCrownJewel = node.type === 'database' || node.type === 'storage';
        
        // Group container
        const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
        let nodeClass = `node-group ${node.type}`;
        if (isSelected) nodeClass += ' selected';
        if (isCompromised) nodeClass += ' compromised';
        if (isCrownJewel && state.selectedId !== node.id) {
            // highlight potential targets
            nodeClass += ' crown-jewel';
        }
        
        g.setAttribute('class', nodeClass);
        g.setAttribute('id', node.id);
        g.setAttribute('transform', `translate(${node.x}, ${node.y})`);
        
        // Background rectangle
        const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        rect.setAttribute('width', NODE_WIDTH);
        rect.setAttribute('height', NODE_HEIGHT);
        rect.setAttribute('class', 'node-rect');
        g.appendChild(rect);
        
        // Node Icon (FontAwesome character inside SVG)
        const iconText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        iconText.setAttribute('x', 20);
        iconText.setAttribute('y', 42);
        iconText.setAttribute('class', 'node-icon');
        iconText.setAttribute('font-family', '"Font Awesome 6 Free"');
        iconText.setAttribute('font-weight', '900');
        iconText.textContent = NODE_TYPES[node.type].icon;
        g.appendChild(iconText);
        
        // Node Label (Name)
        const nameText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        nameText.setAttribute('x', 48);
        nameText.setAttribute('y', 33);
        nameText.setAttribute('class', 'node-label');
        nameText.textContent = truncateString(node.name, 14);
        g.appendChild(nameText);
        
        // Node Type Label
        const typeText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        typeText.setAttribute('x', 48);
        typeText.setAttribute('y', 48);
        typeText.setAttribute('class', 'node-type-label');
        typeText.textContent = NODE_TYPES[node.type].label;
        g.appendChild(typeText);
        
        // Port Handles
        // Output port handle (right side)
        if (node.type !== 'database' && node.type !== 'storage') {
            const outPort = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            outPort.setAttribute('cx', NODE_WIDTH);
            outPort.setAttribute('cy', NODE_HEIGHT / 2);
            outPort.setAttribute('r', 4.5);
            outPort.setAttribute('class', 'port output-port');
            outPort.setAttribute('title', 'Drag to connect to another component');
            
            outPort.addEventListener('mousedown', (e) => {
                e.stopPropagation();
                startConnection(node.id, e);
            });
            g.appendChild(outPort);
        }
        
        // Input port handle (left side)
        if (node.type !== 'attacker') {
            const inPort = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            inPort.setAttribute('cx', 0);
            inPort.setAttribute('cy', NODE_HEIGHT / 2);
            inPort.setAttribute('r', 4.5);
            inPort.setAttribute('class', 'port input-port');
            
            // Mouseup over input port creates link
            inPort.addEventListener('mouseup', (e) => {
                e.stopPropagation();
                completeConnection(node.id);
            });
            g.appendChild(inPort);
        }
        
        // Vulnerability Warning Badge (small red triangle in top-right)
        if (node.vulnerable) {
            const badgeGroup = document.createElementNS('http://www.w3.org/2000/svg', 'g');
            badgeGroup.setAttribute('transform', `translate(${NODE_WIDTH - 15}, 0)`);
            
            const badgeBg = document.createElementNS('http://www.w3.org/2000/svg', 'path');
            badgeBg.setAttribute('d', 'M 8 -2 L 18 15 L -2 15 Z');
            badgeBg.setAttribute('class', 'node-vuln-badge');
            badgeGroup.appendChild(badgeBg);
            
            const badgeIcon = document.createElementNS('http://www.w3.org/2000/svg', 'text');
            badgeIcon.setAttribute('x', 5);
            badgeIcon.setAttribute('y', 11);
            badgeIcon.setAttribute('class', 'node-vuln-icon');
            badgeIcon.textContent = '\uf071'; // exclamation triangle icon
            badgeGroup.appendChild(badgeIcon);
            
            g.appendChild(badgeGroup);
        }
        
        // Node Interaction Listeners
        g.addEventListener('mousedown', (e) => {
            e.stopPropagation();
            if (state.isDrawingLink) return;
            
            selectElement(node.id, 'node');
            
            // Setup node dragging
            state.isDraggingNode = true;
            state.draggedNodeId = node.id;
            const mouseCoords = getMouseCoords(e);
            state.dragOffset = {
                x: mouseCoords.x - node.x,
                y: mouseCoords.y - node.y
            };
        });
        
        g.addEventListener('mouseup', (e) => {
            if (state.isDrawingLink && state.linkSourceNodeId !== node.id) {
                e.stopPropagation();
                completeConnection(node.id);
            }
        });
        
        nodesGroup.appendChild(g);
    });
}

// --- Selection & Form Syncing ---
function selectElement(id, type = null) {
    state.selectedId = id;
    state.selectedType = type;
    
    // Toggle active state styling on canvas elements
    renderWorkspace();
    
    if (!id) {
        configEmpty.classList.remove('hidden');
        configNodeForm.classList.add('hidden');
        configEdgeForm.classList.add('hidden');
        return;
    }
    
    configEmpty.classList.add('hidden');
    
    if (type === 'node') {
        configEdgeForm.classList.add('hidden');
        configNodeForm.classList.remove('hidden');
        
        const node = state.nodes.find(n => n.id === id);
        if (!node) return;
        
        // Sync header details
        document.getElementById('config-node-name').value = node.name;
        document.getElementById('config-node-type-label').textContent = NODE_TYPES[node.type].label;
        document.getElementById('config-node-icon').innerHTML = `<i class="fa-solid ${getFontAwesomeClass(node.type)}"></i>`;
        
        // Setup vulnerable checkbox
        const vulnChk = document.getElementById('config-node-vulnerable');
        vulnChk.checked = node.vulnerable;
        
        // Hide Vulnerable status for attacker
        if (node.type === 'attacker') {
            vulnChk.parentElement.classList.add('hidden');
        } else {
            vulnChk.parentElement.classList.remove('hidden');
        }
        
        // Populate and filter security controls toggles
        const allowedControls = NODE_TYPES[node.type].controls;
        
        Object.keys(CONTROL_DOM_MAP).forEach(ctrlKey => {
            const row = document.getElementById(`ctrl-${ctrlKey}-row`);
            if (allowedControls.includes(ctrlKey)) {
                row.classList.remove('hidden');
                const chk = document.getElementById(CONTROL_DOM_MAP[ctrlKey]);
                chk.checked = node.securityControls[ctrlKey];
            } else {
                row.classList.add('hidden');
            }
        });
        
    } else if (type === 'edge') {
        configNodeForm.classList.add('hidden');
        configEdgeForm.classList.remove('hidden');
        
        const edge = state.edges.find(e => e.id === id);
        if (!edge) return;
        
        const fromNode = state.nodes.find(n => n.id === edge.from);
        const toNode = state.nodes.find(n => n.id === edge.to);
        
        document.getElementById('config-edge-nodes').textContent = 
            `${fromNode ? fromNode.name : 'Unknown'} → ${toNode ? toNode.name : 'Unknown'}`;
            
        document.getElementById('config-edge-protocol').value = edge.protocol;
        document.getElementById('config-edge-auth').value = edge.auth;
    }
}

// --- Canvas Controls & Navigation ---
function setupCanvasEvents() {
    // 1. Mouse Dragging & Panning on Background
    canvasContainer.addEventListener('mousedown', (e) => {
        // Deselect if clicking on empty space
        if (e.target.id === 'workspace' || e.target.tagName === 'rect') {
            selectElement(null);
            
            // Start Canvas Panning
            state.isPanning = true;
            state.panStart = {
                x: e.clientX - state.pan.x,
                y: e.clientY - state.pan.y
            };
        }
    });
    
    window.addEventListener('mousemove', (e) => {
        const mouseCoords = getMouseCoords(e);
        
        // Handle node dragging
        if (state.isDraggingNode && state.draggedNodeId) {
            const node = state.nodes.find(n => n.id === state.draggedNodeId);
            if (node) {
                // snap to grid of 10px for cleaner layouts
                node.x = Math.round((mouseCoords.x - state.dragOffset.x) / 10) * 10;
                node.y = Math.round((mouseCoords.y - state.dragOffset.y) / 10) * 10;
                
                // Keep node within reasonable canvas boundary
                node.x = Math.max(10, Math.min(node.x, 1900));
                node.y = Math.max(10, Math.min(node.y, 1400));
                
                renderWorkspace();
            }
            return;
        }
        
        // Handle drawing connection lines
        if (state.isDrawingLink) {
            tempLine.setAttribute('x2', mouseCoords.x);
            tempLine.setAttribute('y2', mouseCoords.y);
            return;
        }
        
        // Handle canvas panning
        if (state.isPanning) {
            state.pan.x = e.clientX - state.pan.x; // temporarily calculate delta
            state.pan.x = e.clientX - state.panStart.x;
            state.pan.y = e.clientY - state.panStart.y;
            applyTransform();
        }
    });
    
    window.addEventListener('mouseup', () => {
        if (state.isDraggingNode) {
            state.isDraggingNode = false;
            state.draggedNodeId = null;
            updateSystem(); // recalculate threat state on drag finish
        }
        
        if (state.isDrawingLink) {
            state.isDrawingLink = false;
            tempLine.classList.add('hidden');
        }
        
        if (state.isPanning) {
            state.isPanning = false;
        }
    });
    
    // 2. Drag & Drop creation from Toolbox
    workspace.addEventListener('dragover', (e) => {
        e.preventDefault();
    });
    
    workspace.addEventListener('drop', (e) => {
        e.preventDefault();
        const type = e.dataTransfer.getData('text/plain');
        if (!type || !NODE_TYPES[type]) return;
        
        // Calculate drop position
        const rect = workspace.getBoundingClientRect();
        const dropX = (e.clientX - rect.left - state.pan.x) / state.scale;
        const dropY = (e.clientY - rect.top - state.pan.y) / state.scale;
        
        // Add Node
        const newNode = createNodeObj(type, null, dropX - NODE_WIDTH/2, dropY - NODE_HEIGHT/2);
        state.nodes.push(newNode);
        
        selectElement(newNode.id, 'node');
        updateSystem();
    });
    
    // Zoom Buttons
    document.getElementById('btn-zoom-in').addEventListener('click', () => {
        state.scale = Math.min(state.scale + 0.1, 1.5);
        applyTransform();
    });
    
    document.getElementById('btn-zoom-out').addEventListener('click', () => {
        state.scale = Math.max(state.scale - 0.1, 0.5);
        applyTransform();
    });
    
    document.getElementById('btn-zoom-reset').addEventListener('click', () => {
        state.scale = 1.0;
        state.pan = { x: 0, y: 0 };
        applyTransform();
    });
}

function applyTransform() {
    edgesGroup.setAttribute('transform', `translate(${state.pan.x}, ${state.pan.y}) scale(${state.scale})`);
    nodesGroup.setAttribute('transform', `translate(${state.pan.x}, ${state.pan.y}) scale(${state.scale})`);
    document.getElementById('btn-zoom-reset').textContent = `${Math.round(state.scale * 100)}%`;
}

function centerCanvas(targetX, targetY) {
    const containerWidth = canvasContainer.clientWidth;
    const containerHeight = canvasContainer.clientHeight;
    
    state.scale = 1.0;
    state.pan.x = (containerWidth / 2) - targetX;
    state.pan.y = (containerHeight / 2) - targetY;
    applyTransform();
}

function getMouseCoords(e) {
    const rect = workspace.getBoundingClientRect();
    return {
        x: (e.clientX - rect.left - state.pan.x) / state.scale,
        y: (e.clientY - rect.top - state.pan.y) / state.scale
    };
}

// --- Connection / Port Logic ---
function startConnection(nodeId, e) {
    const node = state.nodes.find(n => n.id === nodeId);
    if (!node) return;
    
    state.isDrawingLink = true;
    state.linkSourceNodeId = nodeId;
    
    // Start coords at Output Port
    const x = node.x + NODE_WIDTH;
    const y = node.y + NODE_HEIGHT / 2;
    
    state.tempLineStart = { x, y };
    tempLine.setAttribute('x1', x);
    tempLine.setAttribute('y1', y);
    tempLine.setAttribute('x2', x);
    tempLine.setAttribute('y2', y);
    tempLine.classList.remove('hidden');
}

function completeConnection(targetNodeId) {
    if (!state.isDrawingLink || !state.linkSourceNodeId) return;
    
    const fromId = state.linkSourceNodeId;
    const toId = targetNodeId;
    
    // Prevent self-connections or duplicate connections
    if (fromId === toId) return;
    
    const exists = state.edges.some(e => e.from === fromId && e.to === toId);
    if (!exists) {
        // Choose intelligent default protocol based on source/target node types
        let protocol = 'HTTP';
        const fromNode = state.nodes.find(n => n.id === fromId);
        const toNode = state.nodes.find(n => n.id === toId);
        
        if (toNode && toNode.type === 'database') {
            protocol = 'SQL';
        } else if (fromNode && fromNode.securityControls.encryption) {
            protocol = 'HTTPS';
        }
        
        const newEdge = createEdgeObj(fromId, toId, protocol, 'None');
        state.edges.push(newEdge);
        selectElement(newEdge.id, 'edge');
    }
    
    state.isDrawingLink = false;
    tempLine.classList.add('hidden');
    updateSystem();
}

// --- Toolbox Click Creation fallback ---
function setupToolboxEvents() {
    document.querySelectorAll('.tool-item').forEach(item => {
        // toolbox drag setup
        item.addEventListener('dragstart', (e) => {
            e.dataTransfer.setData('text/plain', item.dataset.type);
        });
        
        // click backup
        item.addEventListener('click', () => {
            const type = item.dataset.type;
            const containerWidth = canvasContainer.clientWidth;
            const containerHeight = canvasContainer.clientHeight;
            
            // Spawn node in the visual center of current viewport
            const spawnX = (containerWidth / 2 - state.pan.x) / state.scale - NODE_WIDTH / 2;
            const spawnY = (containerHeight / 2 - state.pan.y) / state.scale - NODE_HEIGHT / 2;
            
            const newNode = createNodeObj(type, null, spawnX, spawnY);
            state.nodes.push(newNode);
            selectElement(newNode.id, 'node');
            updateSystem();
        });
    });
}

// --- Configuration Form Input Event Listeners ---
function setupConfigFormEvents() {
    // 1. Node name update
    document.getElementById('config-node-name').addEventListener('input', (e) => {
        if (state.selectedType === 'node' && state.selectedId) {
            const node = state.nodes.find(n => n.id === state.selectedId);
            if (node) {
                node.name = e.target.value;
                renderWorkspace();
            }
        }
    });
    
    // 2. Node controls toggles
    Object.keys(CONTROL_DOM_MAP).forEach(ctrlKey => {
        document.getElementById(CONTROL_DOM_MAP[ctrlKey]).addEventListener('change', (e) => {
            if (state.selectedType === 'node' && state.selectedId) {
                const node = state.nodes.find(n => n.id === state.selectedId);
                if (node) {
                    node.securityControls[ctrlKey] = e.target.checked;
                    updateSystem();
                }
            }
        });
    });
    
    // 3. Node Vulnerable toggle
    document.getElementById('config-node-vulnerable').addEventListener('change', (e) => {
        if (state.selectedType === 'node' && state.selectedId) {
            const node = state.nodes.find(n => n.id === state.selectedId);
            if (node) {
                node.vulnerable = e.target.checked;
                updateSystem();
            }
        }
    });
    
    // 4. Delete Node
    document.getElementById('btn-delete-node').addEventListener('click', () => {
        if (state.selectedType === 'node' && state.selectedId) {
            const nodeId = state.selectedId;
            // Delete node
            state.nodes = state.nodes.filter(n => n.id !== nodeId);
            // Delete associated edges
            state.edges = state.edges.filter(e => e.from !== nodeId && e.to !== nodeId);
            selectElement(null);
            updateSystem();
        }
    });
    
    // 5. Edge configuration dropdowns
    document.getElementById('config-edge-protocol').addEventListener('change', (e) => {
        if (state.selectedType === 'edge' && state.selectedId) {
            const edge = state.edges.find(edge => edge.id === state.selectedId);
            if (edge) {
                edge.protocol = e.target.value;
                updateSystem();
            }
        }
    });
    
    document.getElementById('config-edge-auth').addEventListener('change', (e) => {
        if (state.selectedType === 'edge' && state.selectedId) {
            const edge = state.edges.find(edge => edge.id === state.selectedId);
            if (edge) {
                edge.auth = e.target.value;
                updateSystem();
            }
        }
    });
    
    // 6. Delete Connection
    document.getElementById('btn-delete-edge').addEventListener('click', () => {
        if (state.selectedType === 'edge' && state.selectedId) {
            state.edges = state.edges.filter(e => e.id !== state.selectedId);
            selectElement(null);
            updateSystem();
        }
    });
}

// --- Header Buttons ---
function setupHeaderActions() {
    document.getElementById('btn-load-demo').addEventListener('click', () => {
        loadStandardTemplate();
    });
    
    document.getElementById('btn-load-cloud').addEventListener('click', () => {
        loadCloudNativeTemplate();
    });
    
    document.getElementById('btn-clear').addEventListener('click', () => {
        if (confirm('Clear workspace components? This will reset the simulator.')) {
            clearWorkspace();
        }
    });
}

// --- Tab Panel Setup ---
function setupTabs() {
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            // Remove active classes
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            
            // Add active class to button and tab target
            btn.classList.add('active');
            const target = btn.dataset.tab;
            document.getElementById(`tab-${target}`).classList.add('active');
        });
    });
}

// --- Core Update Pipeline ---
function updateSystem() {
    // 1. Evaluate STRIDE Threats
    if (window.threatEngine) {
        window.threatEngine.analyzeWorkspace(state);
    }
    
    // 2. Render workspace visuals
    renderWorkspace();
    
    // 3. Update active simulator drop-downs
    if (window.simulator) {
        window.simulator.refreshOptions(state);
    }
}

// --- Utilities ---
function truncateString(str, num) {
    if (str.length <= num) return str;
    return str.slice(0, num) + '...';
}

function getFontAwesomeClass(type) {
    switch (type) {
        case 'attacker': return 'fa-user-secret';
        case 'user': return 'fa-user';
        case 'frontend': return 'fa-laptop-code';
        case 'gateway': return 'fa-route';
        case 'api': return 'fa-server';
        case 'database': return 'fa-database';
        case 'storage': return 'fa-box-open';
        case 'external': return 'fa-puzzle-piece';
        default: return 'fa-shield-halved';
    }
}
