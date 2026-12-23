(function () {
  "use strict";

  var form = document.querySelector("[data-device-form]");
  if (form) {
    var field = function (name) {
      return form.elements.namedItem(name);
    };
    var versionInputs = Array.prototype.slice.call(
      form.querySelectorAll('input[name="snmp_version"]')
    );
    var v2cPanel = form.querySelector('[data-snmp-panel="v2c"]');
    var v3Panel = form.querySelector('[data-snmp-panel="v3"]');
    var levelSelect = field("v3_security_level");
    var authBlocks = Array.prototype.slice.call(
      form.querySelectorAll('[data-level-needs="auth"]')
    );
    var privBlocks = Array.prototype.slice.call(
      form.querySelectorAll('[data-level-needs="priv"]')
    );
    var preview = {
      endpoint: form.querySelector("[data-preview-endpoint]"),
      name: form.querySelector("[data-preview-name]"),
      protocol: form.querySelector("[data-preview-protocol]"),
      interval: form.querySelector("[data-preview-interval]"),
      state: form.querySelector("[data-preview-state]"),
      led: form.querySelector("[data-preview-led]")
    };

    var valueOf = function (element) {
      return element && typeof element.value === "string" ? element.value.trim() : "";
    };

    var selectedVersion = function () {
      for (var i = 0; i < versionInputs.length; i += 1) {
        if (versionInputs[i].checked) {
          return versionInputs[i].value;
        }
      }
      return "v2c";
    };

    var syncPanels = function () {
      var version = selectedVersion();
      if (v2cPanel) {
        v2cPanel.hidden = version !== "v2c";
      }
      if (v3Panel) {
        v3Panel.hidden = version !== "v3";
      }
      var level = levelSelect ? levelSelect.value : "authPriv";
      authBlocks.forEach(function (block) {
        block.hidden = level === "noAuthNoPriv";
      });
      privBlocks.forEach(function (block) {
        block.hidden = level !== "authPriv";
      });
    };

    var syncPreview = function () {
      var version = selectedVersion();
      var host = valueOf(field("host")) || "адрес не указан";
      var port = valueOf(field("port")) || "161";
      var deviceName = valueOf(field("name")) || "Без имени";
      var interval = valueOf(field("poll_interval_seconds"));
      var enabled = field("enabled") ? field("enabled").checked : true;
      var level = levelSelect ? levelSelect.value : "authPriv";

      if (preview.endpoint) {
        preview.endpoint.textContent = host + ":" + port;
      }
      if (preview.name) {
        preview.name.textContent = deviceName;
      }
      if (preview.protocol) {
        preview.protocol.textContent =
          version === "v3" ? "SNMP v3 · " + level : "SNMP v2c";
      }
      if (preview.interval) {
        preview.interval.textContent = interval
          ? interval + " с"
          : "60 с (по умолчанию)";
      }
      if (preview.state) {
        preview.state.textContent = enabled
          ? "Будет опрашиваться"
          : "Опрос отключён";
      }
      if (preview.led) {
        preview.led.classList.toggle("led--preview", enabled);
        preview.led.classList.toggle("led--disabled", !enabled);
      }
    };

    var sync = function () {
      syncPanels();
      syncPreview();
    };

    form.addEventListener("input", sync);
    form.addEventListener("change", sync);
    sync();
  }

  var confirmForms = document.querySelectorAll("form[data-confirm]");
  Array.prototype.forEach.call(confirmForms, function (confirmForm) {
    confirmForm.addEventListener("submit", function (event) {
      var message = confirmForm.getAttribute("data-confirm");
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
})();
