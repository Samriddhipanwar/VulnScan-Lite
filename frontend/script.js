const API_BASE = "";

async function loadDashboard() {
    try {
        const response = await fetch(`${API_BASE}/api/scans`);

        if (!response.ok) {
            throw new Error("Could not load scan history.");
        }

        const data = await response.json();
        const scans = data.scans || [];

        document.getElementById("totalScans").textContent =
            data.total_scans;

        const completed = scans.filter(
            scan => scan.status === "completed"
        );

        document.getElementById("completedScans").textContent =
            completed.length;

        let scores = [];

        for (const scan of completed) {
            try {
                const resultResponse = await fetch(
                    `${API_BASE}/api/scan/${scan.scan_id}/result`
                );

                if (resultResponse.ok) {
                    const resultData = await resultResponse.json();
                    const score = resultData.result?.security_score?.score;

                    if (typeof score === "number") {
                        scores.push(score);
                    }
                }
            } catch (error) {
                console.error(error);
            }
        }

        const average = scores.length
            ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length)
            : 0;

        document.getElementById("averageScore").textContent = average;

        await displayHistory(scans);

    } catch (error) {
        document.getElementById("scanHistory").textContent =
            "Unable to connect to the API. Start the backend server first.";
    }
}



async function displayHistory(scans) {
    const table = document.getElementById("scanHistory");
    table.replaceChildren();

    if (scans.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 5;
        cell.textContent = "No scans available yet.";
        row.appendChild(cell);
        table.appendChild(row);
        return;
    }

    for (const scan of scans) {
        const row = document.createElement("tr");

        const websiteCell = document.createElement("td");
        websiteCell.textContent = scan.url || "-";

        const statusCell = document.createElement("td");
        statusCell.textContent = scan.status || "-";

        const idCell = document.createElement("td");
        idCell.textContent = scan.scan_id || "-";

        const scoreCell = document.createElement("td");
        scoreCell.textContent = "Loading...";

        const actionCell = document.createElement("td");

        if (scan.status === "completed") {
            const viewButton = document.createElement("button");
            viewButton.className = "action-button";
            viewButton.textContent = "View Report";
            viewButton.addEventListener("click", () => {
                window.open(
                    `/report?scan_id=${encodeURIComponent(scan.scan_id)}`,
                    "_blank"
                );
            });
            
            actionCell.appendChild(viewButton);
        } else {
            actionCell.textContent = "-";
        }

        if (scan.status === "completed") {
            try {
                const response = await fetch(
                    `${API_BASE}/api/scan/${scan.scan_id}/result`
                );

                if (response.ok) {
                    const data = await response.json();
                    const score = data.result?.security_score?.score;

                    scoreCell.textContent =
                        typeof score === "number"
                            ? `${score}/100`
                            : "Unavailable";
                } else {
                    scoreCell.textContent = "Unavailable";
                }
            } catch (error) {
                scoreCell.textContent = "Unavailable";
            }
        } else {
            scoreCell.textContent = "-";
        }

        row.append(
            websiteCell,
            statusCell,
            idCell,
            scoreCell,
            actionCell
        );

        table.appendChild(row);
    }
}


async function startScan() {
    const urlInput = document.getElementById("websiteUrl");
    const message = document.getElementById("scanMessage");
    const button = document.querySelector("#scanner button");

    const url = urlInput.value.trim();

    if (!url) {
        message.textContent = "Please enter a fixture URL.";
        return;
    }

    button.disabled = true;
    message.textContent = "Submitting scan...";

    try {
        const response = await fetch(`${API_BASE}/api/scan`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok) {
            const errorMessage = Array.isArray(data.detail)
                ? data.detail.map(error => error.msg || "Invalid input").join(", ")
                : typeof data.detail === "string"
                    ? data.detail
                    : "Please enter a valid URL.";

            throw new Error(errorMessage);
        }

        message.textContent = "Scan submitted. Waiting for result...";

        let status = "pending";

        while (status === "pending" || status === "running") {
            await new Promise(resolve => setTimeout(resolve, 1000));

            const statusResponse = await fetch(
                `${API_BASE}/api/scan/${data.scan_id}/status`
            );

            const statusData = await statusResponse.json();
            status = statusData.status;
        }

        if (status === "completed") {
            message.textContent = "Scan completed successfully!";
        } else {
            message.textContent = "Scan failed. Please try again.";
        }

        await loadDashboard();

    } catch (error) {
        message.textContent = error.message;
    } finally {
        button.disabled = false;
    }
}

document.addEventListener("DOMContentLoaded", loadDashboard);
