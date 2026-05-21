(function threatCheckInjected() {
  "use strict";

  const reported = new Set();

  function report(kind, finding) {
    const key = `${kind}|${finding.api || finding.area || finding.type}|${finding.method || finding.key || finding.url || ""}`;
    if (reported.has(key)) {
      return;
    }
    reported.add(key);
    window.postMessage({
      source: "threatcheck-page",
      kind,
      finding: {
        ...finding,
        timestamp: Date.now()
      }
    }, "*");
  }

  function wrapPrototype(prototype, method, api) {
    if (!prototype || typeof prototype[method] !== "function") {
      return;
    }
    const original = prototype[method];
    if (original.__threatcheckWrapped) {
      return;
    }
    const wrapped = function wrappedThreatCheckMethod(...args) {
      report("fingerprint", { api, method });
      return Reflect.apply(original, this, args);
    };
    wrapped.__threatcheckWrapped = true;
    Object.defineProperty(prototype, method, {
      configurable: true,
      writable: true,
      value: wrapped
    });
  }

  function wrapStorage(area) {
    if (!window.Storage || !Storage.prototype || typeof Storage.prototype.setItem !== "function") {
      return;
    }
    const original = Storage.prototype.setItem;
    if (original.__threatcheckWrapped) {
      return;
    }
    const wrapped = function wrappedSetItem(key, value) {
      report("storage", {
        area: this === window.sessionStorage ? "sessionStorage" : area,
        key: String(key),
        size: String(value || "").length,
        action: "setItem"
      });
      return Reflect.apply(original, this, [key, value]);
    };
    wrapped.__threatcheckWrapped = true;
    Object.defineProperty(Storage.prototype, "setItem", {
      configurable: true,
      writable: true,
      value: wrapped
    });
  }

  wrapPrototype(window.HTMLCanvasElement && HTMLCanvasElement.prototype, "toDataURL", "Canvas");
  wrapPrototype(window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, "getImageData", "Canvas");
  wrapPrototype(window.WebGLRenderingContext && WebGLRenderingContext.prototype, "getParameter", "WebGL");
  wrapPrototype(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype, "getParameter", "WebGL2");
  wrapPrototype(window.AudioContext && AudioContext.prototype, "createOscillator", "AudioContext");
  wrapPrototype(window.AudioContext && AudioContext.prototype, "createDynamicsCompressor", "AudioContext");
  wrapPrototype(window.webkitAudioContext && webkitAudioContext.prototype, "createOscillator", "AudioContext");
  wrapPrototype(window.webkitAudioContext && webkitAudioContext.prototype, "createDynamicsCompressor", "AudioContext");
  wrapStorage("localStorage");

  function wrapHistory(method) {
    if (!window.history || typeof history[method] !== "function") {
      return;
    }
    const original = history[method];
    history[method] = function wrappedHistoryState(...args) {
      report("hijacking", {
        type: `history_${method}`,
        severity: "low",
        url: String(args[2] || location.href),
        evidence: `Script chamou history.${method}`
      });
      return Reflect.apply(original, this, args);
    };
  }

  function wrapLocation(method) {
    try {
      const original = window.location[method].bind(window.location);
      Object.defineProperty(window.location, method, {
        configurable: true,
        value(url) {
          report("hijacking", {
            type: `location_${method}`,
            severity: "medium",
            url: String(url),
            evidence: `Script chamou location.${method} para redirecionar a pagina`
          });
          return original(url);
        }
      });
    } catch (_error) {
      // Alguns navegadores/paginas tornam window.location nao configuravel.
    }
  }

  wrapHistory("pushState");
  wrapHistory("replaceState");
  wrapLocation("assign");
  wrapLocation("replace");
}());
