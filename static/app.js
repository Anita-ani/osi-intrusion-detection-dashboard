async function lookupIP() {
  const ip = document.getElementById("ipInput").value.trim();
  if (!ip) {
    alert("Please enter an IP address");
    return;
  }

  document.getElementById("output").innerHTML = "⏳ Fetching data...";

  try {
    const response = await fetch(`http://127.0.0.1:8000/check-ip/${ip}`);
    const data = await response.json();

    let html = "";
    for (const source in data) {
      html += `
        <div class="result-card">
          <h3>${source}</h3>
          <pre>${JSON.stringify(data[source], null, 2)}</pre>
        </div>
      `;
    }

    document.getElementById("output").innerHTML = html;
  } catch (error) {
    document.getElementById("output").innerHTML = "❌ Error fetching data. Check console.";
    console.error(error);
  }
}
