"use strict";

const chartInstances = {};

let analyticsLoading = false;

const chartColors = {
    critical: "#fb7185",
    high: "#fb923c",
    medium: "#facc15",
    low: "#34d399",
    blue: "#38bdf8",
    purple: "#a78bfa"
};

function chartOptions(horizontal = false) {
    return {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: horizontal ? "y" : "x",

        plugins: {
            legend: {
                labels: {
                    color: "#b4c2d5"
                }
            }
        },

        scales: {
            x: {
                ticks: {
                    color: "#8b9bb2",
                    ...(horizontal ? { precision: 0 } : {})
                },
                grid: {
                    color: "#253248"
                },
                ...(horizontal ? { beginAtZero: true } : {})
            },

            y: {
                beginAtZero: true,
                ticks: {
                    color: "#8b9bb2",
                    precision: 0
                },
                grid: {
                    color: "#253248"
                }
            }
        }
    };
}

function destroyChart(id) {
    if (chartInstances[id]) {
        chartInstances[id].destroy();
        delete chartInstances[id];
    }
}

function showEmptyState(id, title, description, state = "empty") {
    destroyChart(id);

    const canvas = document.getElementById(id);
    const emptyState = document.getElementById(`${id}Empty`);

    if (!canvas || !emptyState) {
        return;
    }

    canvas.hidden = true;

    emptyState.dataset.state = state;
    emptyState.querySelector("h3").textContent = title;
    emptyState.querySelector("p").textContent = description;

    emptyState.hidden = false;
}

function replaceChart(id, configuration) {
    destroyChart(id);

    const canvas = document.getElementById(id);
    const emptyState = document.getElementById(`${id}Empty`);

    if (!canvas || !emptyState) {
        throw new Error("Required analytics element is missing.");
    }

    emptyState.hidden = true;
    canvas.hidden = false;

    chartInstances[id] = new Chart(canvas, configuration);
}

function validCount(value) {
    return (
        Number.isSafeInteger(value) &&
        value >= 0
    );
}

function validateAnalytics(data) {
    if (
        !data ||
        typeof data !== "object" ||
        !data.severity ||
        typeof data.severity !== "object" ||
        !Array.isArray(data.attack_types) ||
        !Array.isArray(data.event_activity) ||
        !data.investigation_status ||
        typeof data.investigation_status !== "object"
    ) {
        throw new Error("Invalid analytics response.");
    }

    for (const value of Object.values(data.severity)) {
        if (!validCount(value)) {
            throw new Error("Invalid severity statistics.");
        }
    }

    for (const item of data.attack_types) {
        if (
            !item ||
            typeof item.alert_type !== "string" ||
            !validCount(item.total)
        ) {
            throw new Error("Invalid attack statistics.");
        }
    }

    for (const item of data.event_activity) {
        if (
            !item ||
            typeof item.day !== "string" ||
            !validCount(item.total)
        ) {
            throw new Error("Invalid event activity.");
        }
    }

    for (const value of Object.values(data.investigation_status)) {
        if (!validCount(value)) {
            throw new Error("Invalid investigation statistics.");
        }
    }
}

function renderSeverityChart(data) {
    const labels = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW"
    ];

    const values = labels.map(
        label => data.severity[label] || 0
    );

    if (values.every(value => value === 0)) {
        showEmptyState(
            "severityChart",
            "No security alerts",
            "No security alerts have been generated yet."
        );

        return;
    }

    replaceChart("severityChart", {
        type: "doughnut",

        data: {
            labels,

            datasets: [{
                data: values,

                backgroundColor: [
                    chartColors.critical,
                    chartColors.high,
                    chartColors.medium,
                    chartColors.low
                ],

                borderColor: "#111b2b",
                borderWidth: 3
            }]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            plugins: {
                legend: {
                    position: "bottom",

                    labels: {
                        color: "#b4c2d5",
                        padding: 20
                    }
                }
            }
        }
    });
}

function renderAttackChart(data) {
    const attacks = data.attack_types.filter(
        item => item.total > 0
    );

    if (attacks.length === 0) {
        showEmptyState(
            "attackChart",
            "No detected threats",
            "Detected attack types will appear here."
        );

        return;
    }

    replaceChart("attackChart", {
        type: "bar",

        data: {
            labels: attacks.map(
                item => item.alert_type.replaceAll("_", " ")
            ),

            datasets: [{
                label: "Detected Alerts",

                data: attacks.map(
                    item => item.total
                ),

                backgroundColor: chartColors.blue,
                borderRadius: 6
            }]
        },

        options: chartOptions(true)
    });
}

function renderActivityChart(data) {
    const activity = data.event_activity;

    if (
        activity.length === 0 ||
        activity.every(item => item.total === 0)
    ) {
        showEmptyState(
            "activityChart",
            "No security event history",
            "Recorded security events will appear here."
        );

        return;
    }

    replaceChart("activityChart", {
        type: "line",

        data: {
            labels: activity.map(
                item => item.day
            ),

            datasets: [{
                label: "Security Events",

                data: activity.map(
                    item => item.total
                ),

                borderColor: chartColors.blue,
                backgroundColor: "rgba(56, 189, 248, 0.12)",
                fill: true,
                tension: 0.35,
                pointRadius: 4
            }]
        },

        options: chartOptions()
    });
}

function renderInvestigationSummary(data) {
    const container = document.getElementById(
        "investigationSummary"
    );

    const statuses = [
        ["OPEN", "Open"],
        ["INVESTIGATING", "Investigating"],
        ["RESOLVED", "Resolved"],
        ["FALSE_POSITIVE", "False Positive"]
    ];

    container.replaceChildren();

    for (const [key, label] of statuses) {
        const card = document.createElement("div");
        card.className = "investigation-card";

        const name = document.createElement("span");
        name.textContent = label;

        const count = document.createElement("strong");
        count.textContent = data.investigation_status[key] || 0;

        card.append(name, count);
        container.append(card);
    }
}

function renderAnalyticsError() {
    const description = (
        "Analytics could not be loaded. " +
        "Use Refresh Analytics to try again."
    );

    for (const id of [
        "severityChart",
        "attackChart",
        "activityChart"
    ]) {
        showEmptyState(
            id,
            "Analytics unavailable",
            description,
            "error"
        );
    }

    const container = document.getElementById(
        "investigationSummary"
    );

    const message = document.createElement("p");
    message.textContent = "Investigation statistics unavailable.";

    container.replaceChildren(message);
}

async function loadAnalytics() {
    if (analyticsLoading) {
        return;
    }

    analyticsLoading = true;

    const message = document.getElementById(
        "analyticsMessage"
    );

    const button = document.getElementById(
        "refreshAnalytics"
    );

    const grid = document.getElementById(
        "analyticsGrid"
    );

    button.disabled = true;
    button.textContent = "Refreshing...";
    grid.setAttribute("aria-busy", "true");

    message.dataset.state = "loading";
    message.textContent = "Loading analytics...";

    const controller = new AbortController();

    const timeout = setTimeout(
        () => controller.abort(),
        15000
    );

    try {
        const response = await fetch("/api/analytics", {
            cache: "no-store",
            signal: controller.signal
        });

        if (!response.ok) {
            throw new Error("Analytics request failed.");
        }

        const data = await response.json();

        validateAnalytics(data);

        if (typeof Chart === "undefined") {
            throw new Error(
                "Local chart library is unavailable."
            );
        }

        renderSeverityChart(data);
        renderAttackChart(data);
        renderActivityChart(data);
        renderInvestigationSummary(data);

        message.dataset.state = "success";
        message.textContent = "Analytics updated successfully.";

    } catch (error) {
        renderAnalyticsError();

        message.dataset.state = "error";

        message.textContent = (
            "Unable to load analytics. " +
            "Please try refreshing."
        );

        console.error("Analytics refresh failed:", error);

    } finally {
        clearTimeout(timeout);

        analyticsLoading = false;

        button.disabled = false;
        button.textContent = "\u21BB Refresh Analytics";

        grid.setAttribute("aria-busy", "false");
    }
}

document.getElementById("refreshAnalytics")
    .addEventListener("click", loadAnalytics);

loadAnalytics();