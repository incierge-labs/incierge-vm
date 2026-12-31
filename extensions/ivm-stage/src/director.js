(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const works = JSON.parse($("works").textContent);
  const frames = $("frames").content.children;
  const phases = ["Baseline", "Single-variable reversal", "Boundary", "Recovery"];
  const duration = 60000, slot = duration / works.length;
  let work = -1, phase = -1, live, reference, presets, current, ready, touched;
  let auto = true, elapsed = 0, start = performance.now(), seq = 0;
  const item = () => works[work];
  const act = () => item().acts[Math.min(phase,2)];
  const pressed = (el,on) => el.setAttribute("aria-pressed",String(on));
  const selection = x => Array.isArray(x) && x.every(v => typeof v === "string");
  const parameter = x => selection(x) || ["boolean","string"].includes(typeof x) || Number.isFinite(x);
  const display = x => Array.isArray(x) ? JSON.stringify(x) : String(x);

  function mode() {
    $("mode").textContent = auto ? "● Auto tour" : elapsed >= duration ? "Tour complete" : "Human control";
    $("take").hidden = !auto;
    $("resume").hidden = auto;
  }
  function pause() {
    auto = false;
    mode();
  }
  function mount(id) {
    const box = $(id);
    box.querySelector("iframe")?.remove();
    const frame = frames[work].cloneNode(true);
    frame.title = item().title + (id === "live" ? " live" : " baseline");
    const inputs = item().acts[0].inputs || {};
    frame.addEventListener("load", () => {
      frame.contentWindow.postMessage({type:"ivm-stage:discover",inputs},"*");
    }, {once:true});
    box.append(frame);
    return frame;
  }
  function closeComparison() {
    reference?.remove();
    reference = null;
    $("original").hidden = true;
    pressed($("compare"),false);
  }
  function select(index) {
    closeComparison();
    work = index;
    ready = false;
    touched = false;
    presets = item().acts.map(a => a.inputs);
    $("title").textContent = item().title;
    $("status").textContent = "Starting the application…";
    Array.from($("tabs").children).forEach((b,i) => pressed(b,i === work));
    live = mount("live");
  }
  function badge() {
    const {receipt,missing} = act();
    $("badge").classList.toggle("pass",!!receipt && !touched);
    $("badge").textContent = receipt ? touched ?
      "Unverified after human interaction · receipt applies to the original app" :
      "Verified · " + receipt.tests_executed + " tests" :
      item().missing.length || missing.length ? "Incomplete · unverified" : "Unverified";
  }
  function evidence() {
    const {receipt,missing,output} = act();
    const issues = [...item().missing,...missing];
    badge();
    $("hash").textContent = receipt ? "Receipt SHA-256\n" + receipt.receipt_sha256 : "";
    if (!receipt) issues.push("No verified test evidence for this act.");
    if (!issues.length) issues.push("No limitations listed by the author.");
    $("missing").replaceChildren(...issues.map(text => {
      const li = document.createElement("li");
      li.textContent = text;
      return li;
    }));
    $("output").textContent = output;
    $("capture").hidden = !output;
  }
  function edited() {
    // Presets restore inputs, not internal app state. Only a reload clears this.
    touched = true;
    $("status").textContent = "Human interaction · Resume restores inputs. Reset reloads the app.";
    badge();
  }
  function parameters() {
    const fields = Object.entries(current).map(([name,value]) => {
      const label = document.createElement("label"), input = document.createElement("input");
      const original = presets[0]?.[name];
      label.append(name + " · " + display(original) + " →");
      label.classList.toggle("changed",display(value) !== display(original));
      input.type = typeof value === "number" ? "number" : typeof value === "boolean" ? "checkbox" : "text";
      if (input.type === "checkbox") input.checked = value;
      else { input.value = display(value); input.step = "any"; }
      input.addEventListener("focus",pause);
      input.oninput = () => {
        pause();
        let next = input.type === "checkbox" ? input.checked :
          input.type === "number" ? input.valueAsNumber : input.value;
        if (Array.isArray(value)) {
          try { next = JSON.parse(next); } catch { return; }
          if (!selection(next)) return;
        }
        if (!parameter(next)) return;
        current[name] = next;
        edited();
        label.classList.toggle("changed",display(next) !== display(original));
        inject(live,current);
      };
      label.append(input);
      return label;
    });
    $("params").replaceChildren(...fields);
  }
  function inject(frame,inputs) {
    if (!ready || !frame) return;
    const count = Object.keys(inputs).length;
    if (frame === live) {
      $("status").textContent = count ? "Sending the preset…" :
        "No mapped inputs. Explore the app directly or provide presets in stage.json.";
    }
    if (!count) return;
    const data = {inputs, act:frame === live ? Math.min(3,phase+1) : 1,
      recovery:frame === live && phase === 3};
    frame.contentWindow.postMessage({type:"ivm-stage:apply",...data,seq:frame === live ? ++seq : 0},"*");
    // Keep the app's authored message contract separate from extra DOM defaults.
    if (item().acts[1].inputs) {
      data.inputs = Object.fromEntries(Object.keys(item().acts[0].inputs).map(k => [k,inputs[k]]));
    }
    frame.contentWindow.postMessage({type:"ivm-stage:preset",...data},"*");
  }
  function show(index,next,reload = false) {
    if (index !== work || reload) select(index);
    phase = next;
    current = {...presets[phase === 3 ? 0 : phase]};
    $("recover").hidden = phase !== 2;
    $("caption").textContent = "Live application · " + phases[phase];
    $("step").textContent = "0" + Math.min(phase+1,3) + " / 03";
    Array.from($("acts").children).forEach((b,i) => pressed(b,i === Math.min(phase,2)));
    $("headline").textContent = phase === 3 ? "Recovery" : act().title || phases[phase];
    $("why").textContent = phase === 3 ? "Restore the baseline inputs in the running app." : act().why;
    evidence();
    parameters();
    inject(live,current);
  }
  addEventListener("message", e => {
    const m = e.data;
    if (reference && e.source === reference.contentWindow) {
      if (m?.type === "ivm:ready") inject(reference,presets[0] || {});
      return;
    }
    if (!live || e.source !== live.contentWindow || !m) return;
    if (m.type === "ivm:ready" && !ready) {
      ready = true;
      if (presets[1]) {
        // Restore even controls omitted from a partial playbook on every act.
        presets = presets.map(inputs => ({...m.base,...inputs}));
      } else {
        const base = {...m.base,...presets[0]};
        const key = m.variable;
        if (Object.hasOwn(base,key) && typeof key === "string" && parameter(m.alternative) && parameter(m.limit)) {
          presets = [base,{...base,[key]:m.alternative},{...base,[key]:m.limit}];
        } else presets = [base,base,base];
      }
      current = {...presets[phase === 3 ? 0 : phase],...current};
      parameters();
      inject(live,current);
      if (reference) inject(reference,presets[0]);
    } else if (m.type === "ivm:take" || m.type === "ivm:edit") {
      pause();
      edited();
      if (m.type === "ivm:edit" && Object.hasOwn(current,m.name) && parameter(m.value)) {
        current[m.name] = m.value;
        ++seq;
        parameters();
      }
    } else if (m.type === "ivm:applied" && m.seq === seq && Number.isInteger(m.count)) {
      $("status").textContent = m.count + " of " + Object.keys(current).length +
        " controls matched · preset sent by postMessage. Interact to pause.";
    }
  });

  function progress() {
    $("progress").value = elapsed;
    $("clock").textContent = (elapsed >= duration ? "01:00" :
      "00:" + String(Math.floor(elapsed/1000)).padStart(2,"0")) + " / 01:00";
  }
  function jump(index,next,reload = false) {
    pause();
    elapsed = slot * (index + (next === 3 ? 5/6 : next/3));
    show(index,next,reload);
    progress();
    mode();
  }
  works.forEach((w,i) => {
    const b = document.createElement("button");
    b.textContent = w.title;
    b.onclick = () => jump(i,0);
    $("tabs").append(b);
  });
  $("tabs").hidden = works.length < 2;
  Array.from($("acts").children).forEach((b,i) => b.onclick = () => jump(work,i));
  $("take").onclick = pause;
  $("recover").onclick = () => jump(work,3);
  $("reset").onclick = () => jump(work,0,true);
  $("resume").onclick = () => {
    if (elapsed >= duration) { elapsed = 0; show(0,0,true); }
    else show(work,phase);
    start = performance.now() - elapsed;
    auto = true;
    mode();
  };
  $("compare").onclick = () => {
    pause();
    if (reference) { closeComparison(); return; }
    $("original").hidden = false;
    pressed($("compare"),true);
    reference = mount("original");
    reference.inert = true;
  };
  function tick(now) {
    if (auto) {
      // A frame timestamp can precede the click that resumed the tour.
      elapsed = Math.max(elapsed,Math.min(duration,now-start));
      // Keep exact act boundaries from rounding down to the previous act.
      const position = (elapsed + .01)/slot;
      const index = Math.min(works.length-1,Math.floor(position));
      const fraction = position-index;
      const next = fraction >= 5/6 ? 3 : Math.floor(fraction*3);
      if (work !== index || phase !== next) show(index,next);
      progress();
      if (elapsed >= duration) pause();
    }
    requestAnimationFrame(tick);
  }
  show(0,0);
  mode();
  requestAnimationFrame(tick);
})();
