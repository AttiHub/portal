var API_BASE = "/api/documents";

function searchDocuments(query) {
    if (query.length < 2) return;
    fetch(API_BASE + "/?q=" + query)
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var tbody = document.querySelector(".data-table tbody");
            tbody.innerHTML = "";
            data.documents.forEach(function(doc) {
                var row = "<tr>" +
                    "<td class='mono'>" + doc.serial_number + "</td>" +
                    "<td><a href='" + API_BASE + "/" + doc.uuid + "'>" + doc.title + "</a></td>" +
                    "<td>" + doc.classification_level + "</td>" +
                    "<td>" + doc.status + "</td>" +
                    "<td>" + (doc.document_type || "-") + "</td>" +
                    "<td>" + (doc.created_at || "-") + "</td>" +
                    "<td><a href='" + API_BASE + "/" + doc.uuid + "/download' class='btn btn-xs'>Download</a></td>" +
                    "</tr>";
                tbody.innerHTML += row;
            });
        });
}

function filterByStatus(status) {
    var url = API_BASE + "/";
    if (status) url += "?status=" + status;
    fetch(url)
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var tbody = document.querySelector(".data-table tbody");
            tbody.innerHTML = "";
            data.documents.forEach(function(doc) {
                var row = "<tr>" +
                    "<td class='mono'>" + doc.serial_number + "</td>" +
                    "<td>" + doc.title + "</td>" +
                    "<td>" + doc.classification_level + "</td>" +
                    "<td>" + doc.status + "</td>" +
                    "<td>" + (doc.document_type || "-") + "</td>" +
                    "<td>" + (doc.created_at || "-") + "</td>" +
                    "<td><a href='" + API_BASE + "/" + doc.uuid + "/download'>DL</a></td>" +
                    "</tr>";
                tbody.innerHTML += row;
            });
        });
}

document.addEventListener("DOMContentLoaded", function() {
    var params = new URLSearchParams(window.location.search);
    var msg = params.get("msg");
    if (msg) {
        var banner = document.createElement("div");
        banner.className = "alert alert-info";
        banner.innerHTML = msg;
        document.querySelector(".container").prepend(banner);
    }
});
