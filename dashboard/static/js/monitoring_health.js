"use strict";

(function () {

    const panel = document.getElementById(
        "monitoring-health"
    );

    if (!panel) {
        return;
    }

    const refreshInterval = 5000;

        const setupPanel = document.getElementById(
        "mh-permission-setup"
    );

    const setupInstructions = document.getElementById(
        "mh-setup-instructions"
    );

    const configureButton = document.getElementById(
        "mh-configure-button"
    );

    const copyButton = document.getElementById(
        "mh-copy-command"
    );

    if (configureButton && setupInstructions) {

        configureButton.addEventListener("click", () => {

            const opening = setupInstructions.hidden;

            setupInstructions.hidden = !opening;

            configureButton.textContent = opening
                ? "Hide Setup Instructions"
                : "Configure Monitoring";

            configureButton.setAttribute(
                "aria-expanded",
                String(opening)
            );

        });

    }

    if (copyButton) {

        copyButton.addEventListener("click", async () => {

            const command = document.getElementById(
                "mh-permission-command"
            );

            const feedback = document.getElementById(
                "mh-copy-feedback"
            );

            if (!command || !feedback) {
                return;
            }

            try {

                await navigator.clipboard.writeText(
                    command.textContent.trim()
                );

                feedback.textContent =
                    "Command copied. Replace the example account before running it.";

            } catch (error) {

                feedback.textContent =
                    "Please select and copy the command manually.";

            }

        });

    }

    function updatePermissionSetup(data) {

        if (!setupPanel) {
            return;
        }

        setupPanel.hidden = !(
            data.permission_granted === false
            && data.permission_reason === "permission_denied"
        );

    }


    function setValue(id, value, color = "") {

        const element = document.getElementById(id);

        if (!element) {
            return;
        }

        element.textContent = value;

        element.classList.remove(
            "good",
            "warning",
            "danger",
            "neutral",
            "info"
        );

        if (color) {
            element.classList.add(color);
        }
    }

    function formatTimestamp(timestamp) {

        if (!timestamp) {
            return "Not yet collected";
        }

        const date = new Date(timestamp);

        if (Number.isNaN(date.getTime())) {
            return "Unavailable";
        }

        return date.toLocaleString();
    }

    function renderStatus(data) {
        updatePermissionSetup(data);

        setValue(
            "mh-dashboard",
            "Online",
            "good"
        );

        if (data.permission_granted === true) {

            setValue(
                "mh-permissions",
                "Granted",
                "good"
            );

        } else if (data.permission_granted === false) {

            setValue(
                "mh-permissions",
                "Required",
                "warning"
            );

        } else {

            setValue(
                "mh-permissions",
                "Not checked",
                "neutral"
            );
        }

        const states = {
            active: {
                label: "Active",
                overall: "Operational",
                color: "good"
            },
            collecting: {
                label: "Collecting",
                overall: "Collecting events",
                color: "info"
            },
            starting: {
                label: "Starting",
                overall: "Initializing",
                color: "info"
            },
            inactive: {
                label: "Inactive",
                overall: "Monitoring inactive",
                color: "warning"
            },
            error: {
                label: "Error",
                overall: "Collection error",
                color: "danger"
            },
            stale: {
                label: "Unresponsive",
                overall: "Status overdue",
                color: "danger"
            },
            unknown: {
                label: "Unknown",
                overall: "Status unavailable",
                color: "neutral"
            }
        };

        const state = states[data.collector_status]
            || states.unknown;

        setValue(
            "mh-overall",
            state.overall,
            state.color
        );

        setValue(
            "mh-collector",
            state.label,
            state.color
        );

        setValue(
            "mh-interval",
            `${data.interval_seconds ?? "--"} seconds`
        );

        setValue(
            "mh-cycles",
            data.completed_cycles ?? "--",
            "info"
        );

        setValue(
            "mh-errors",
            data.collection_errors ?? "--",
            data.collection_errors > 0
                ? "danger"
                : "good"
        );

        setValue(
            "mh-events",
            data.total_saved_events ?? "--",
            "info"
        );

        setValue(
            "mh-alerts",
            data.last_saved_alerts ?? "--"
        );

        setValue(
            "mh-last-success",
            formatTimestamp(
                data.last_successful_collection
            )
        );

        setValue(
            "mh-message",
            data.message || "No status information.",
            state.color
        );
    }

    function renderUnavailable() {

        if (setupPanel) {
            setupPanel.hidden = true;
        }

        setValue(
            "mh-overall",
            "Connection unavailable",
            "danger"
        );

        setValue(
            "mh-dashboard",
            "Unreachable",
            "danger"
        );

        setValue(
            "mh-collector",
            "Unknown",
            "neutral"
        );

        setValue(
            "mh-permissions",
            "Unknown",
            "neutral"
        );

        [
            "mh-interval",
            "mh-cycles",
            "mh-errors",
            "mh-events",
            "mh-alerts",
            "mh-last-success"
        ].forEach(id => {
            setValue(id, "--", "neutral");
        });

        setValue(
            "mh-message",
            "Unable to retrieve monitoring status. Retrying...",
            "danger"
        );
    }

    async function refreshStatus() {

        const controller = new AbortController();

        const timeout = setTimeout(
            () => controller.abort(),
            4000
        );

        try {

            const response = await fetch(
                "/api/monitoring-status",
                {
                    cache: "no-store",
                    signal: controller.signal
                }
            );

            if (!response.ok) {
                throw new Error(
                    "Monitoring status request failed."
                );
            }

            const data = await response.json();

            renderStatus(data);

        } catch (error) {

            renderUnavailable();

        } finally {

            clearTimeout(timeout);

            setTimeout(
                refreshStatus,
                refreshInterval
            );
        }
    }

    refreshStatus();

})();