(function () {
  "use strict";

  function protect(form) {
    var field = document.createElement("input");
    field.type = "hidden";
    field.name = "csrf_token";
    form.appendChild(field);

    fetch("csrf/token", {credentials: "same-origin"})
      .then(function (response) {
        return response.json();
      })
      .then(function (body) {
        field.value = body.token;
      })
      .catch(function () {
        // Leave the field empty; the server rejects the submission either way.
      });
  }

  function init() {
    var form = document.querySelector('form[action$="/login"]');
    if (form) {
      protect(form);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
