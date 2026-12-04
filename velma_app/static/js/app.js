// Shared browser helpers. Page-specific scripts can extend this later.
(function () {
  "use strict";

  document.querySelectorAll(".wrap table").forEach(function (table) {
    if (table.parentElement.classList.contains("tablebox")) return;
    var box = document.createElement("div");
    box.className = "tablebox";
    table.parentNode.insertBefore(box, table);
    box.appendChild(table);
  });
})();
