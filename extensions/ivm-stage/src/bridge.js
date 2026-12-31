(() => {
  "use strict";
  // Run before application code, including on browsers without WebRTC CSP support.
  for (const name of ["RTCPeerConnection", "webkitRTCPeerConnection",
                      "mozRTCPeerConnection", "RTCIceGatherer"]) {
    if (name in window) {
      Object.defineProperty(window, name, {value: undefined, configurable: false, writable: false});
    }
  }
  const send = (type, data = {}) => parent.postMessage({type, ...data}, "*");
  let initial = {};
  // A radio group is one control whose value is the selected option.
  const group = el => el.name ? Array.from(document.querySelectorAll("input[type=radio]"))
    .filter(r => r.name === el.name && r.form === el.form) : [el];
  const option = (el,i,all) => all.filter(r => r.value === el.value).length === 1 ?
    el.value : el.id || "option_" + (i+1);
  // Use the same one-to-one keys for discovery, injection and human edits.
  function controls() {
    const fields = new Map();
    for (const el of document.querySelectorAll("input,select,textarea")) {
      if (el.disabled || el.readOnly ||
          ["password","file","hidden","button","reset","submit","image"].includes(el.type)) continue;
      if (el.type === "radio" && group(el).find(r => !r.disabled) !== el) continue;
      let name = el.id && Object.hasOwn(initial,el.id) ? el.id : el.name || el.id;
      if (!name || fields.has(name)) name = el.id || "control_" + (fields.size+1);
      while (fields.has(name)) name += "_";
      if (!["__proto__","constructor","prototype"].includes(name)) fields.set(name,el);
    }
    return fields;
  }
  const numeric = el => el.type === "range" || el.type === "number";
  const selection = value => Array.isArray(value) ? value : [String(value)];
  const read = el => el.type === "checkbox" ? el.checked :
    el.type === "select-multiple" ? Array.from(el.selectedOptions,o => o.value) :
    el.type === "radio" ? group(el).map((r,i,all) => r.checked ? option(r,i,all) : "").join("") :
    numeric(el) && Number.isFinite(el.valueAsNumber) ? el.valueAsNumber : el.value;
  function matches(el,value) {
    const actual = read(el);
    return Array.isArray(actual) ? JSON.stringify(actual) === JSON.stringify(selection(value)) :
      String(actual) === String(value);
  }
  function write(el,value) {
    if (el.type === "radio") {
      const all = group(el), next = all.find((r,i) => option(r,i,all) === String(value));
      if (next) next.checked = true;
      else if (value === "") for (const r of all) r.checked = false;
    } else if (el.type === "select-multiple") {
      const selected = new Set(selection(value));
      for (const o of el.options) o.selected = selected.has(o.value);
    } else if (el.type === "checkbox") el.checked = Boolean(value);
    else el.value = String(value);
  }

  // Infer only actual editable controls when a work has no authored tour.
  function discover() {
    const base = Object.create(null);
    let alternative, limit, variable;
    controls().forEach((el,name) => {
      const value = Object.hasOwn(initial,name) ? initial[name] : read(el);
      base[name] = value;
      if (variable) return;
      if (numeric(el) && Number.isFinite(Number(value))) {
        const baseline = Number(value);
        const low = el.min === "" ? (el.type === "range" ? 0 : baseline-10) : Number(el.min);
        const high = el.max === "" ? (el.type === "range" ? 100 : baseline+10) : Number(el.max);
        if (!(high > low)) return;
        // Let the browser snap to the legal step grid without changing the live app.
        const probe = el.cloneNode();
        function snap(target,up) {
          probe.value = String(target);
          if (probe.validity.stepMismatch) {
            if (up) probe.stepUp();
            else probe.stepDown();
          }
          return probe.valueAsNumber;
        }
        const first = snap(low,true), last = snap(high,false);
        if (!(last > first)) return;
        limit = baseline === last ? first : last;
        const mid = snap(first + (last-first)/2,true);
        alternative = [mid,first].find(x => x !== baseline && x !== limit) ?? limit;
      } else if (el.type === "checkbox") {
        alternative = limit = !value;
      } else if (el.type === "select-multiple") {
        const selected = new Set(selection(value));
        const options = Array.from(el.options);
        const enabled = options.filter(o => !o.disabled);
        if (!enabled.length) return;
        const values = test => options.filter(o => o.disabled ? selected.has(o.value) : test(o))
          .map(o => o.value);
        alternative = values(o => o === enabled[0] ? !selected.has(o.value) : selected.has(o.value));
        // Choose all or none, keeping the boundary distinct from the first toggle.
        limit = values(() => !selected.has(enabled.at(-1).value));
      } else if (el.tagName === "SELECT" || el.type === "radio") {
        const choices = el.type === "radio" ? group(el) : Array.from(el.options);
        const options = choices.map((o,i) => o.disabled ? null :
          el.type === "radio" ? option(o,i,choices) : o.value)
          .filter(x => x !== null && x !== String(value));
        if (!options.length) return;
        alternative = options[0];
        limit = options.at(-1);
      } else if (["text","search","textarea"].includes(el.type)) {
        alternative = value + " A";
        limit = value === "" ? "A" : "";
      } else return;
      variable = name;
    });
    send("ivm:ready", {base,variable,alternative,limit});
  }

  addEventListener("message", e => {
    if (e.source !== parent) return;
    if (e.data?.type === "ivm-stage:discover") {
      initial = e.data.inputs;
      discover();
      return;
    }
    if (e.data?.type !== "ivm-stage:apply") return;
    const {inputs, seq} = e.data;
    // An event handler may replace the DOM, so look up the control for every event.
    for (const name of Object.keys(inputs)) {
      for (const type of ["input","change"]) {
        const el = controls().get(name);
        if (!el) break;
        if (type === "input") {
          // Avoid triggering app actions for untouched, unspecified defaults.
          if (!Object.hasOwn(initial,name) && matches(el,inputs[name])) break;
          write(el,inputs[name]);
        }
        const target = el.type === "radio" && group(el).find(r => r.checked) || el;
        target.dispatchEvent(new Event(type,{bubbles:true}));
      }
    }
    const fields = controls();
    const count = Object.keys(inputs).filter(name =>
      fields.has(name) && matches(fields.get(name),inputs[name])).length;
    send("ivm:applied",{seq,count});
  });

  for (const type of ["pointerdown","click","keydown","wheel","input","change","touchstart"]) {
    addEventListener(type, e => {
      if (!e.isTrusted) return;
      if (type === "input" || type === "change") {
        for (const [name,el] of controls()) {
          if (el === e.target || el.type === "radio" && group(el).includes(e.target)) {
            return send("ivm:edit",{name,value:read(el)});
          }
        }
      }
      send("ivm:take");
    }, {capture:true, passive:true});
  }
})();
