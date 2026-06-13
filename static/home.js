// Maps a firewall result status to the result-box style class and icon.
const STATUS_DISPLAY = {
    safe: { boxClass: "success", icon: "✅", label: "Safe" },
    suspicious: { boxClass: "warning", icon: "🔍", label: "Suspicious" },
    malicious: { boxClass: "danger", icon: "🚨", label: "Malicious" },
};

// Toggle the simulated-IP field's emphasis depending on the selected firewall.
function updateIpFieldVisibility() {
    const firewallType = document.getElementById("firewall-type").value;
    const ipGroup = document.getElementById("ip-input-group");
    ipGroup.style.opacity = firewallType === "rate_limit" ? "1" : "0.5";
}

function buildResultCard(data) {
    const display = STATUS_DISPLAY[data.status] || STATUS_DISPLAY.safe;
    const riskScoreRow = (data.risk_score !== undefined && data.risk_score !== null)
        ? `<div class="result-row"><span class="result-label">Risk Score:</span> <span class="result-value">${data.risk_score} / 10</span></div>`
        : "";

    return `
        <div class="result-box ${display.boxClass}">
            <div class="result-icon">${display.icon}</div>
            <div class="result-message">
                <div class="pulse-text">${display.label.toUpperCase()}</div>
                <div class="result-details">
                    <div class="result-row"><span class="result-label">Firewall Type:</span> <span class="result-value">${data.firewall_type}</span></div>
                    <div class="result-row"><span class="result-label">Detection Method:</span> <span class="result-value">${data.detection_method}</span></div>
                    <div class="result-row"><span class="result-label">Attack Type:</span> <span class="result-value">${data.attack_type}</span></div>
                    <div class="result-row"><span class="result-label">Severity:</span> <span class="severity-badge severity-${data.severity}">${data.severity}</span></div>
                    ${riskScoreRow}
                    <div class="result-reason">${data.reason}</div>
                </div>
            </div>
        </div>
    `;
}

const NO_REQUEST_MESSAGE = "No request detected. Please paste a request, URL, or payload before analyzing.";
const INVALID_IP_MESSAGE = "Invalid client IP. Please enter a valid IPv4 address like 127.0.0.1.";
const MAX_HISTORY = 8;
const sessionHistory = [];

function isValidIPv4(ip) {
    const match = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip);
    if (!match) return false;
    return ip.split(".").every((octet) => {
        const n = Number(octet);
        return n >= 0 && n <= 255;
    });
}

function resolveClientIp(rawIp) {
    const trimmed = (rawIp || "").trim();
    return trimmed || "127.0.0.1";
}

function resolveApiError(data) {
    if (data.error === "No request detected") return NO_REQUEST_MESSAGE;
    if (data.error === "Invalid client IP") return INVALID_IP_MESSAGE;
    return data.message || data.error || "Unable to process your request.";
}

function buildValidationErrorCard(title, message) {
    return `
        <div class="result-box error">
            <div class="result-icon">⚠️</div>
            <div class="result-message">
                <div class="pulse-text">${title}</div>
                <div class="sub-text">${message}</div>
            </div>
        </div>
    `;
}

function addToSessionHistory(data, firewallType, clientIp) {
    sessionHistory.unshift({
        firewall: data.firewall_type || firewallType,
        status: data.status,
        attackType: data.attack_type || "None",
        ip: clientIp,
        reason: data.reason || "",
    });
    if (sessionHistory.length > MAX_HISTORY) {
        sessionHistory.pop();
    }
    renderSessionHistory();
}

function renderSessionHistory() {
    const panel = document.getElementById("scan-history");
    const list = document.getElementById("scan-history-list");
    if (!panel || !list || sessionHistory.length === 0) return;

    panel.style.display = "block";
    list.innerHTML = sessionHistory.map((entry) => {
        const statusClass = `history-status-${entry.status}`;
        const shortReason = entry.reason.length > 80
            ? `${entry.reason.slice(0, 80)}...`
            : entry.reason;
        return `<li><span class="${statusClass}">${entry.status.toUpperCase()}</span> | ${entry.firewall} | ${entry.attackType} | IP: ${entry.ip}<br>${shortReason}</li>`;
    }).join("");
}

document.getElementById("submit-btn").addEventListener("click", function () {
    const userInput = document.getElementById("user-input").value.trim();
    const firewallType = document.getElementById("firewall-type").value;
    const clientIp = resolveClientIp(document.getElementById("client-ip").value);
    const resultDiv = document.getElementById("result");

    if (!userInput) {
        document.getElementById("loading").style.display = "none";
        resultDiv.innerHTML = buildValidationErrorCard("Validation Error", NO_REQUEST_MESSAGE);
        resultDiv.querySelector(".result-box").classList.add("fade-in");
        return;
    }

    if (!isValidIPv4(clientIp)) {
        document.getElementById("loading").style.display = "none";
        resultDiv.innerHTML = buildValidationErrorCard("Validation Error", INVALID_IP_MESSAGE);
        resultDiv.querySelector(".result-box").classList.add("fade-in");
        return;
    }

    // Show loading animation
    document.getElementById("loading").style.display = "block";
    resultDiv.innerHTML = "";

    fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            request: userInput,
            firewall_type: firewallType,
            ip: clientIp
        })
    })
    .then(async (response) => {
        const data = await response.json();
        document.getElementById("loading").style.display = "none";

        if (!response.ok) {
            const message = resolveApiError(data);
            resultDiv.innerHTML = buildValidationErrorCard("Validation Error", message);
            resultDiv.querySelector(".result-box").classList.add("fade-in");
            return;
        }

        resultDiv.innerHTML = buildResultCard(data);
        resultDiv.querySelector('.result-box').classList.add('fade-in');
        addToSessionHistory(data, firewallType, clientIp);
    })
    .catch(error => {
        console.error("Error:", error);
        document.getElementById("loading").style.display = "none";
        resultDiv.innerHTML = `
            <div class="result-box error">
                <div class="result-icon">⚠️</div>
                <div class="result-message">
                    <div class="pulse-text">System Error</div>
                    <div class="sub-text">Unable to process your request. Please try again.</div>
                </div>
            </div>
        `;
    });
});

document.addEventListener("DOMContentLoaded", function () {
    updateIpFieldVisibility();
    document.getElementById("firewall-type").addEventListener("change", updateIpFieldVisibility);

    const prevButton = document.querySelector(".tip-nav-btn.prev");
    const nextButton = document.querySelector(".tip-nav-btn.next");
    const slides = document.querySelectorAll(".tip-slide");
    let currentIndex = 0;

    function changeSlide() {
        slides.forEach((slide, index) => {
            slide.classList.remove("active");
            if (index === currentIndex) {
                slide.classList.add("active");
            }
        });
    }

    prevButton.addEventListener("click", () => {
        currentIndex = (currentIndex === 0) ? slides.length - 1 : currentIndex - 1;
        changeSlide();
    });

    nextButton.addEventListener("click", () => {
        currentIndex = (currentIndex === slides.length - 1) ? 0 : currentIndex + 1;
        changeSlide();
    });

    // Initial slide display
    changeSlide();
});

// Add this CSS to your styles
const styles = `
.result-box {
    padding: 1.5rem;
    border-radius: 12px;
    display: flex;
    align-items: flex-start;
    gap: 1.5rem;
    animation: slideIn 0.3s ease-out;
}

.result-box.danger {
    background: rgba(255, 0, 0, 0.1);
    border: 1px solid rgba(255, 0, 0, 0.2);
}

.result-box.warning {
    background: rgba(222, 49, 99, 0.1); /* Cherry red background */
    border: 1px solid rgba(222, 49, 99, 0.5);
    animation: pulseGlow 1.8s ease-in-out infinite;
    box-shadow: 0 0 10px rgba(222, 49, 99, 0.3);
}

@keyframes pulseGlow {
    0%, 100% {
        transform: scale(1);
        box-shadow: 0 0 10px rgba(222, 49, 99, 0.3);
    }
    50% {
        transform: scale(1.03);
        box-shadow: 0 0 20px rgba(222, 49, 99, 0.5);
    }
}

.result-box.success {
    background: rgba(0, 255, 0, 0.1);
    border: 1px solid rgba(0, 255, 0, 0.2);
}

.result-box.error {
    background: rgba(255, 165, 0, 0.1);
    border: 1px solid rgba(255, 165, 0, 0.2);
}

.result-icon {
    font-size: 2.5rem;
    animation: pulseIcon 2s infinite;
}

.result-message {
    flex: 1;
    text-align: left;
}

.pulse-text {
    font-size: 1.2rem;
    font-weight: 700;
    margin-bottom: 0.75rem;
    letter-spacing: 1px;
    animation: pulseText 2s infinite;
}

.sub-text {
    color: rgba(255, 255, 255, 0.7);
    font-size: 0.9rem;
}

.result-details {
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
}

.result-row {
    font-size: 0.95rem;
    color: rgba(255, 255, 255, 0.85);
}

.result-label {
    color: #00FFD1;
    font-weight: 500;
    margin-right: 0.4rem;
}

.result-reason {
    margin-top: 0.5rem;
    font-size: 0.9rem;
    color: rgba(255, 255, 255, 0.7);
    line-height: 1.4;
}

.severity-badge {
    display: inline-block;
    padding: 0.15rem 0.6rem;
    border-radius: 999px;
    font-size: 0.8rem;
    font-weight: 600;
    text-transform: uppercase;
}

.severity-low {
    background: rgba(0, 255, 0, 0.15);
    color: #00ff00;
}

.severity-medium {
    background: rgba(255, 165, 0, 0.15);
    color: #ffa500;
}

.severity-high {
    background: rgba(255, 100, 0, 0.15);
    color: #ff6400;
}

.severity-critical {
    background: rgba(255, 0, 0, 0.2);
    color: #ff4444;
}

@keyframes slideIn {
    from {
        transform: translateY(-10px);
        opacity: 0;
    }
    to {
        transform: translateY(0);
        opacity: 1;
    }
}

@keyframes pulseIcon {
    0%, 100% { transform: scale(1); }
    50% { transform: scale(1.1); }
}

@keyframes pulseText {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.8; }
}

.fade-in {
    animation: fadeIn 0.5s ease-out;
}

@keyframes fadeIn {
    from { opacity: 0; }
    to { opacity: 1; }
}
`;

// Add styles to document
const styleSheet = document.createElement("style");
styleSheet.textContent = styles;
document.head.appendChild(styleSheet);
