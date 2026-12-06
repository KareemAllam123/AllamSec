"use strict";

document.addEventListener("DOMContentLoaded", function () {
    const filters = document.querySelectorAll(
        "select[data-auto-submit]"
    );

    filters.forEach(function (filter) {
        filter.addEventListener("change", function () {
            if (filter.form) {
                filter.form.requestSubmit();
            }
        });
    });
});
