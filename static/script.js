document.addEventListener("DOMContentLoaded", () => {
    const apiUrl = "http://localhost:8000";
    let trendChart, sourcesChart;
    let currentLogsPage = 1;
    const logsPerPage = 10;
    let trendRefreshInterval;

    // Initialize the dashboard
    initDashboard();

    // Event listeners
    document.getElementById("refresh-btn").addEventListener("click", refreshDashboard);
    document.getElementById("time-range").addEventListener("change", (e) => {
        // Clear existing interval when time range changes
        clearInterval(trendRefreshInterval);
        fetchTrendData(e.target.value);
        // Restart real-time updates if needed
        if (e.target.value === "1h" || e.target.value === "24h") {
            startTrendRefresh();
        }
    });
    document.getElementById("load-more").addEventListener("click", loadMoreLogs);
    document.getElementById("upload-form").addEventListener("submit", handleFileUpload);

    // Initialize dashboard components
    function initDashboard() {
        updateTime();
        setInterval(updateTime, 60000);
        initCharts();
        refreshDashboard();
        startTrendRefresh(); // Start real-time updates
    }

    function startTrendRefresh() {
        // Refresh trend data every 30 seconds for real-time updates
        trendRefreshInterval = setInterval(() => {
            const timeRange = document.getElementById("time-range").value;
            fetchTrendData(timeRange);
        }, 30000);
    }

    function updateTime() {
        const now = new Date();
        document.getElementById("current-time").textContent = now.toLocaleString();
    }

    function initCharts() {
        const trendCtx = document.getElementById("trend-chart").getContext("2d");
        const sourcesCtx = document.getElementById("sources-chart").getContext("2d");
        
        // Initialize trend chart with enhanced configuration
        trendChart = new Chart(trendCtx, {
            type: "line",
            data: { 
                labels: [], 
                datasets: [
                    {
                        label: "Threat Severity",
                        data: [],
                        fill: true,
                        backgroundColor: "rgba(79, 209, 197, 0.2)",
                        borderColor: "#4fd1c5",
                        borderWidth: 2,
                        tension: 0.1,
                        pointBackgroundColor: "#fff",
                        pointRadius: 3,
                        pointHoverRadius: 5
                    },
                    {
                        label: "Critical Threshold",
                        data: [],
                        borderColor: "rgba(229, 62, 62, 0.7)",
                        borderWidth: 1,
                        borderDash: [6, 6],
                        pointRadius: 0,
                        fill: false
                    },
                    {
                        label: "Warning Threshold",
                        data: [],
                        borderColor: "rgba(234, 179, 8, 0.7)",
                        borderWidth: 1,
                        borderDash: [6, 6],
                        pointRadius: 0,
                        fill: false
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "top",
                        labels: {
                            usePointStyle: true,
                            boxWidth: 10
                        }
                    },
                    tooltip: {
                        mode: "index",
                        intersect: false
                    }
                },
                scales: {
                    y: {
                        min: 0,
                        max: 1.0,
                        ticks: {
                            callback: function(value) {
                                if (value === 0.9) return 'Critical';
                                if (value === 0.7) return 'Warning';
                                return value;
                            }
                        }
                    },
                    x: {
                        title: {
                            display: true,
                            text: "Time (UTC)"
                        }
                    }
                },
                animation: {
                    duration: 1000
                }
            }
        });
        
        sourcesChart = new Chart(sourcesCtx, {
            type: "bar",
            data: { 
                labels: [], 
                datasets: [{
                    label: "Log Count",
                    data: [],
                    backgroundColor: "rgba(153, 102, 255, 0.6)",
                    borderColor: "rgba(153, 102, 255, 1)",
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    }
                }
            }
        });
    }

    async function refreshDashboard() {
        const refreshBtn = document.getElementById("refresh-btn");
        const originalText = refreshBtn.innerHTML;
        
        refreshBtn.innerHTML = '<i class="fas fa-sync-alt fa-spin"></i> Refreshing';
        refreshBtn.disabled = true;
        
        try {
            currentLogsPage = 1;
            await Promise.all([
                fetchQuickStats(),
                fetchTrendData(),
                fetchTopSources(),
                fetchLogSummary(),
                fetchRecentLogs()
            ]);
        } catch (error) {
            console.error("Dashboard refresh failed:", error);
            showStatusMessage("Refresh failed", "error");
        } finally {
            refreshBtn.innerHTML = originalText;
            refreshBtn.disabled = false;
        }
    }

    async function fetchQuickStats() {
        try {
            const [summaryRes, recentRes] = await Promise.all([
                fetch(`${apiUrl}/logs/analytics/osi-summary`),
                fetch(`${apiUrl}/logs/logs/recent?limit=50`)
            ]);
            
            const summary = await summaryRes.json();
            const recent = await recentRes.json();
            
            // Calculate total logs from summary
            const totalLogs = Object.values(summary.summary).reduce((a, b) => a + b, 0);
            document.getElementById("total-logs").textContent = totalLogs.toLocaleString();
            
            // Count today's alerts (non-unknown OSI layers)
            const today = new Date().toISOString().split('T')[0];
            const alertsToday = recent.logs.filter(log => 
                log.osi_layer !== 'Unknown' && 
                new Date(log.timestamp).toISOString().startsWith(today)
            ).length;
            
            document.getElementById("alerts-today").textContent = alertsToday.toLocaleString();
        } catch (error) {
            console.error("Error loading quick stats:", error);
            document.getElementById("total-logs").textContent = "ERR";
            document.getElementById("alerts-today").textContent = "ERR";
        }
    }

    async function fetchTrendData(range = "24h") {
        try {
            const res = await fetch(`${apiUrl}/logs/analytics/time-trends?range=${range}`);
            const data = await res.json();
            
            // Process data for Chart.js
            const labels = Object.keys(data.trend);
            const values = Object.values(data.trend).map(day => 
                Object.values(day).reduce((a, b) => a + b, 0));
            
            // Normalize values to 0-1 scale if needed
            const maxValue = Math.max(...values);
            const normalizedValues = maxValue > 0 ? values.map(v => v / maxValue) : values;
            
            // Update existing chart
            trendChart.data.labels = labels;
            trendChart.data.datasets[0].data = normalizedValues;
            
            // Set threshold lines (0.9 for critical, 0.7 for warning)
            trendChart.data.datasets[1].data = Array(labels.length).fill(0.9);
            trendChart.data.datasets[2].data = Array(labels.length).fill(0.7);
            
            trendChart.update();
        } catch (error) {
            console.error("Error loading trend data:", error);
        }
    }

    async function fetchTopSources(limit = 5) {
        try {
            const res = await fetch(`${apiUrl}/logs/analytics/top-sources?limit=${limit}`);
            const data = await res.json();
            
            // Update existing chart
            sourcesChart.data.labels = data.top_sources.map(s => s.source_ip);
            sourcesChart.data.datasets[0].data = data.top_sources.map(s => s.count);
            sourcesChart.update();
        } catch (error) {
            console.error("Error loading top sources:", error);
        }
    }

    async function fetchLogSummary() {
        try {
            const res = await fetch(`${apiUrl}/logs/analytics/osi-summary`);
            const data = await res.json();
            
            // Update all OSI layer counts
            const layers = [
                "application", "presentation", "session", 
                "transport", "network", "data-link", "physical", "unknown"
            ];
            
            const total = Object.values(data.summary).reduce((a, b) => a + b, 0);
            
            layers.forEach(layer => {
                const count = data.summary[layer.charAt(0).toUpperCase() + layer.slice(1)] || 0;
                const percent = total > 0 ? ((count / total) * 100).toFixed(1) : 0;
                
                document.getElementById(`layer-${layer}`).textContent = count.toLocaleString();
                document.getElementById(`percent-${layer}`).textContent = `${percent}%`;
                
                const bar = document.querySelector(`#layer-${layer} ~ td .percentage-bar`);
                if (bar) {
                    bar.style.width = `${percent}%`;
                }
            });
        } catch (error) {
            console.error("Error loading log summary:", error);
            document.getElementById("summary-table").innerHTML = '<p class="error-text">Failed to load summary</p>';
        }
    }

    async function fetchRecentLogs() {
        const tbody = document.querySelector("#recent-logs tbody");
        tbody.innerHTML = '<tr><td colspan="4" class="loading-text">Loading logs...</td></tr>';
        
        try {
            const res = await fetch(`${apiUrl}/logs/logs/recent?limit=${logsPerPage}&page=${currentLogsPage}`);
            const data = await res.json();
            
            if (data.logs.length === 0 && currentLogsPage > 1) {
                document.getElementById("load-more").textContent = "No more logs";
                document.getElementById("load-more").disabled = true;
                return;
            }
            
            let html = '';
            data.logs.forEach(log => {
                const timestamp = new Date(log.timestamp).toLocaleString();
                const layerClass = log.osi_layer ? log.osi_layer.toLowerCase().replace(' ', '-') : 'unknown';
                const severity = log.severity?.toLowerCase() || 'medium';
                const severityText = severity.charAt(0).toUpperCase() + severity.slice(1);
                
                html += `
                <tr class="log-entry">
                    <td class="timestamp">${timestamp}</td>
                    <td class="source-ip">${log.source_ip || 'N/A'}</td>
                    <td><span class="log-type ${layerClass}">${log.osi_layer || 'Unknown'}</span></td>
                    <td><span class="severity-badge ${severity}">${severityText}</span></td>
                </tr>`;
            });
            
            if (currentLogsPage === 1) {
                tbody.innerHTML = html || '<tr><td colspan="4" class="no-logs">No logs found</td></tr>';
            } else {
                tbody.insertAdjacentHTML('beforeend', html);
            }
            
            document.getElementById("load-more").disabled = data.logs.length < logsPerPage;
        } catch (error) {
            console.error("Error loading recent logs:", error);
            tbody.innerHTML = '<tr><td colspan="4" class="error-text">Failed to load logs</td></tr>';
        }
    }

    async function loadMoreLogs() {
        currentLogsPage++;
        await fetchRecentLogs();
    }

    async function handleFileUpload(e) {
        e.preventDefault();
        const fileInput = document.getElementById("log-file");
        const statusElement = document.getElementById("upload-status");
        const btn = e.target.querySelector("button[type='submit']");
        
        if (!fileInput.files?.length) {
            showStatusMessage("Please select a file", "error");
            return;
        }

        const formData = new FormData();
        for (const file of fileInput.files) {
            formData.append("file", file);
        }

        btn.disabled = true;
        showStatusMessage("Uploading files...", "info");
        
        try {
            const response = await fetch(`${apiUrl}/logs/upload`, {
                method: "POST",
                body: formData
            });

            if (!response.ok) {
                const error = await response.json().catch(() => ({}));
                throw new Error(error.detail || "Upload failed");
            }

            const result = await response.json();
            showStatusMessage(`Successfully processed ${result.processed_count} logs`, "success");
            
            if (result.logs?.length) {
                const tbody = document.querySelector("#recent-logs tbody");
                let html = '';
                
                result.logs.slice(0, 10).forEach(log => {
                    const timestamp = new Date(log.timestamp).toLocaleString();
                    const layerClass = log.osi_layer ? log.osi_layer.toLowerCase().replace(' ', '-') : 'unknown';
                    const severity = log.severity?.toLowerCase() || 'medium';
                    const severityText = severity.charAt(0).toUpperCase() + severity.slice(1);
                    
                    html += `
                    <tr class="log-entry highlight-new">
                        <td class="timestamp">${timestamp}</td>
                        <td class="source-ip">${log.source_ip || 'N/A'}</td>
                        <td><span class="log-type ${layerClass}">${log.osi_layer || 'Unknown'}</span></td>
                        <td><span class="severity-badge ${severity}">${severityText}</span></td>
                    </tr>`;
                });
                
                if (tbody.querySelector('.no-logs')) {
                    tbody.innerHTML = html;
                } else {
                    tbody.insertAdjacentHTML('afterbegin', html);
                    
                    setTimeout(() => {
                        document.querySelectorAll('.highlight-new').forEach(el => {
                            el.classList.remove('highlight-new');
                        });
                    }, 2000);
                }
            }
            
            setTimeout(refreshDashboard, 1500);
        } catch (error) {
            console.error("Upload error:", error);
            showStatusMessage(`Upload failed: ${error.message}`, "error");
        } finally {
            btn.disabled = false;
            fileInput.value = "";
        }
    }

    function showStatusMessage(message, type) {
        const statusElement = document.getElementById("upload-status");
        statusElement.textContent = message;
        statusElement.className = type;
        
        if (type === "success") {
            setTimeout(() => {
                if (statusElement.textContent === message) {
                    statusElement.textContent = "";
                    statusElement.className = "";
                }
            }, 5000);
        }
    }
});