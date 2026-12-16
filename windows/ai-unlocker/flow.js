// Adapted from Flow Unlocker's document_start bootstrap. Keep the compatibility
// change local to the known UI flag. Do not rewrite account or RPC responses.
(() => {
  "use strict";
  if (location.origin !== "https://flow.google.com") return;
  const key = "WIZ_global_data";
  const initial = Object.getOwnPropertyDescriptor(window, key);
  if (initial && (!initial.configurable || !initial.writable)) return;
  let data;
  let restoreFlag;
  const read = () => data;
  function set(next) {
    restoreFlag?.();
    restoreFlag = undefined;
    data = next;
    if (!data || typeof data !== "object") return;
    const flag = Object.getOwnPropertyDescriptor(data, "awbSEf");
    if (!flag?.configurable || !flag.writable || typeof flag.value !== "boolean") return;
    let value = flag.value;
    const get = () => typeof value === "boolean" ? true : value;
    Object.defineProperty(data, "awbSEf", {
      configurable: true, enumerable: flag.enumerable, get, set: v => { value = v; }
    });
    restoreFlag = () => {
      const current = Object.getOwnPropertyDescriptor(next, "awbSEf");
      if (current?.get === get && current.configurable) {
        Object.defineProperty(next, "awbSEf", { ...flag, value });
      }
    };
  }
  function stop() {
    restoreFlag?.();
    const current = Object.getOwnPropertyDescriptor(window, key);
    if (current?.get !== read || !current.configurable) return;
    if (!initial && data === undefined) delete window[key];
    else Object.defineProperty(window, key, {
      writable: true, configurable: true, enumerable: initial?.enumerable ?? true, value: data
    });
  }
  Object.defineProperty(window, key, {
    configurable: true, enumerable: initial?.enumerable ?? true, get: read, set
  });
  set(initial?.value);
  document.addEventListener("aiu-flow-stop", stop, { once: true });
  window.addEventListener("pagehide", stop, { once: true });
})();
