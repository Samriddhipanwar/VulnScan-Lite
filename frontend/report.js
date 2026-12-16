
const API_BASE = "http://127.0.0.1:8000";

function addText(parent, text) {
    const element = document.createElement("p");
    element.textContent = text;
    parent.appendChild(element);
}

async function loadReport() {
    const params = new URLSearchParams(window.location.search);
    const scanId = params.get("scan_id");
    const downloadButton = document.getElementById("downloadPdf");

    downloadButton.addEventListener("click", () => {
        window.location.href =
            `${API_BASE}/api/scan/${encodeURIComponent(scanId)}/pdf`;
    });

    if (!scanId) {
        document.getElementById("website").textContent =
            "No scan ID provided.";
        return;
    }

    document.getElementById("scanId").textContent = scanId;

    try {
        const response = await fetch(
            `${API_BASE}/api/scan/${encodeURIComponent(scanId)}/result`
        );

        if (!response.ok) {
            throw new Error("Could not load scan report.");
        }

        const data = await response.json();
        const report = data.result;

        document.getElementById("website").textContent =
            report.url || "-";

        document.getElementById("httpStatus").textContent =
            report.http_status ?? "-";

        const security = report.security_score || {};

        document.getElementById("score").textContent =
            `${security.score ?? 0}/100`;

        document.getElementById("rating").textContent =
            security.rating || "Unknown";

        // Security headers
        const headersContainer = document.getElementById("headers");
        headersContainer.replaceChildren();

        (report.security_headers || []).forEach(header => {
            addText(
                headersContainer,
                `${header.header}: ${header.status}`
            );
        });

        // TLS information
        const tlsContainer = document.getElementById("tls");
        tlsContainer.replaceChildren();

        const tls = report.tls || {};

        addText(tlsContainer, `Status: ${tls.status || "Unknown"}`);
        addText(tlsContainer, `Details: ${tls.details || "Not available"}`);

        // Website details
        const detailsContainer =
            document.getElementById("websiteDetails");

        detailsContainer.replaceChildren();

        const html = report.html_analysis || {};

        addText(detailsContainer, `Title: ${html.title || "Not detected"}`);
        addText(
            detailsContainer,
            `Description: ${html.description || "Not detected"}`
        );
        addText(
            detailsContainer,
            `CMS Hint: ${html.cms_hint || "Not detected"}`
        );

        // Recommendations
        const recommendationsContainer =
            document.getElementById("recommendations");

        recommendationsContainer.replaceChildren();

        const recommendations = report.recommendations || [];

        if (recommendations.length === 0) {
            addText(
                recommendationsContainer,
                "No recommendations available for this sample report."
            );
        }

        recommendations.forEach(item => {
            addText(
                recommendationsContainer,
                `${item.priority}: ${item.issue} — ${item.recommendation}`
            );
        });

    } catch (error) {
        document.getElementById("website").textContent =
            error.message;
    }
}

document.addEventListener("DOMContentLoaded", loadReport);
