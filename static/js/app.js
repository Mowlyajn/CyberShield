document.addEventListener("DOMContentLoaded", function () {
  const el = document.getElementById("severityChart");
  const dataEl = document.getElementById("chartData");
  if (el && dataEl && window.Chart) {
    let values = {};
    try { values = JSON.parse(dataEl.textContent || "{}"); } catch (e) {}
    const labels = ["Critical", "High", "Medium", "Low", "Informational"];
    new Chart(el, {
      type: "doughnut",
      data: { labels, datasets: [{ data: labels.map(x => values[x] || 0), backgroundColor: ["#ff5470","#ff9b54","#f5ca54","#48d5a0","#58a8f5"], borderColor: "#101f31" }] },
      options: { responsive: true, plugins: { legend: { position: "bottom", labels: { color: "#c7d5e4" } } } }
    });
  }
});
