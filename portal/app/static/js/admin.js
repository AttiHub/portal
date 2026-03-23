function runDiagnostic(type) {
    fetch("/admin/run-diagnostic", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({type: type, target: ""})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        document.getElementById("diag-output").textContent = data.stdout || data.stderr || data.error || "No output";
    });
}

function runTargetedDiagnostic() {
    var type = document.getElementById("diag-type").value;
    var target = document.getElementById("diag-target").value;
    fetch("/admin/run-diagnostic", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({type: type, target: target})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        document.getElementById("diag-output").textContent = data.stdout || data.stderr || data.error || "No output";
    });
}

function runQuery() {
    var sql = document.getElementById("sql-query").value;
    if (!sql.trim()) return;
    fetch("/admin/run-query", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({query: sql})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        var container = document.getElementById("query-results");
        if (data.error) {
            container.innerHTML = "<div class='alert alert-danger'>" + data.error + ": " + (data.detail || "") + "</div>";
            return;
        }
        var html = "<table class='data-table'><thead><tr>";
        data.columns.forEach(function(c) { html += "<th>" + c + "</th>"; });
        html += "</tr></thead><tbody>";
        data.rows.forEach(function(row) {
            html += "<tr>";
            data.columns.forEach(function(c) { html += "<td>" + (row[c] || "") + "</td>"; });
            html += "</tr>";
        });
        html += "</tbody></table>";
        html += "<p>" + data.count + " rows returned</p>";
        container.innerHTML = html;
    });
}

function flushCache() {
    fetch("/admin/cache/flush", {method: "POST"})
        .then(function(r) { return r.json(); })
        .then(function(data) { alert(data.message || data.error); });
}

function cleanupTemp() {
    fetch("/admin/maintenance/cleanup", {method: "POST"})
        .then(function(r) { return r.json(); })
        .then(function(data) { alert(data.message + " (" + data.files_removed + " removed)"); });
}
