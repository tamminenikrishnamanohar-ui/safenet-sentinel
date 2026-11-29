const API_BASE_URL = "https" + ":" + "/" + "/" + "safenet-sentinel-mtrd.vercel.app";
const API_URL = API_BASE_URL + "/analyze";

async function analyzeURL() {
    const input = document.getElementById("urlInput");
    const button = document.getElementById("analyzeBtn");
    const error = document.getElementById("errorMessage");
    const results = document.getElementById("results");

    const url = input.value.trim();
    error.textContent = "";
    results.classList.add("hidden");

    if (!url) {
        error.textContent = "Please enter a URL.";
        return;
    }

    button.disabled = true;
    button.textContent = "Analyzing...";

    try {
        const response = await fetch(API_URL, {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({url: url})
        });

        if (!response.ok) {
            throw new Error("HTTP " + response.status);
        }

        const data = await response.json();

        if (!data.valid) {
            error.textContent = data.error || "The URL could not be analyzed.";
            return;
        }

        document.getElementById("riskScore").textContent = data.risk_score;
        document.getElementById("riskLevel").textContent = data.risk_level;
        document.getElementById("riskMessage").textContent = data.message;
        document.getElementById("scannedURL").textContent = data.url;
        document.getElementById("scoreBar").style.width = data.risk_score + "%";

        const level = data.risk_level.toUpperCase();
        document.getElementById("riskLevel").style.color =
            level === "HIGH" ? "#f87171" :
            level === "MEDIUM" ? "#fbbf24" : "#4ade80";

        const list = document.getElementById("findingsList");
        list.replaceChildren();

        if (data.findings && data.findings.length) {
            data.findings.forEach(function(finding) {
                const item = document.createElement("li");
                item.textContent = finding;
                list.appendChild(item);
            });
        } else {
            const item = document.createElement("li");
            item.textContent = "No suspicious indicators detected.";
            list.appendChild(item);
        }

        results.classList.remove("hidden");
        results.scrollIntoView({behavior: "smooth"});

    } catch (err) {
        console.error(err);
        error.textContent = "Analysis failed: " + err.message +
            ". Check backend connection.";
    } finally {
        button.disabled = false;
        button.textContent = "Analyze URL";
    }
}

document.getElementById("urlInput").addEventListener("keydown", function(event) {
    if (event.key === "Enter") analyzeURL();
});
