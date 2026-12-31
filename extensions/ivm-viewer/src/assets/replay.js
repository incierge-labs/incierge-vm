// SPDX-License-Identifier: Apache-2.0
(() => {
  "use strict";
  const byId = id => document.getElementById(id);
  const replay = JSON.parse(byId("replay").textContent);
  const rows = replay.timeline;
  const groups = replay.sibling_branches;
  const last = rows.length - 1;
  const wall = () => byId("mode").value === "wall_aligned";
  const duration = ms => ms == null ? "clock adjusted" : (ms / 1000).toFixed(3) + "s";
  let index = 0;
  let timer = null;

  function node(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  }
  function show(box, row, focus) {
    box.replaceChildren();
    if (!row) {
      box.append(node("p", "No flight at this position."));
      return;
    }
    const label = row.transition.replaceAll("_", " ") + " · " + row.event;
    const title = node("h2", label);
    if (row.failure) title.className = "failed";
    box.append(title, node("p", [row.task, row.execution, row.vm, "SEQ " + row.seq]
      .filter(Boolean).join(" / ")));
    box.append(node("p", [row.state, row.verdict, row.exit_code == null ? "" : "exit " + row.exit_code,
      row.reason].filter(Boolean).join(" · ")));
    if (row.diff_omitted) box.append(node("p", row.diff_omission_reason || "Diff omitted by recorder"));
    if (!row.evidence.length) box.append(node("p", "No CAS references on this flight."));
    for (const item of row.evidence) {
      const d = document.createElement("details");
      d.open = focus === "diff" ? item.role === "diff" :
        ["stderr", "error", "verdict", "court", "verifier", "stdout", "syntax_diagnostics"].includes(item.role)
          && (row.failure || row.transition === "court_verification");
      d.append(node("summary", item.role + " · " + item.bytes + " B" + (item.redacted ? " · redacted" : "")),
        node("code", "SHA-256 " + item.sha256));
      if (item.preview != null) {
        d.append(node("pre", item.preview || "(empty)"));
        if (item.truncated) d.append(node("p", "Showing the first 16 KiB."));
      } else if (replay.public_mask) {
        d.append(node("p", "Content withheld in this public copy."));
      }
      box.append(d);
    }
  }

  const buttons = rows.map((row, i) => {
    const button = node("button", (i + 1) + "  " + row.transition.replaceAll("_", " ")
      + (row.failure ? " !" : "") + (row.has_diff ? " Δ" : "")
      + (row.checkpoint ? " ◆" : "") + "  " + (row.execution || row.task));
    if (row.failure) button.className = "failed";
    button.onclick = () => go(i);
    byId("list").append(button);
    return button;
  });

  function compare() {
    if (!groups.length) return;
    const group = groups[byId("group").selectedIndex];
    const current = rows[index];
    const siblings = rows.filter(r => r.task === group.task && r.epoch === group.epoch
      && group.executions.includes(r.execution));
    const previous = siblings.filter(r => r.step_aligned.step <= index + 1).at(-1);
    const step = previous?.step_aligned.branch_step || 1;
    const time = current.wall_aligned.at_unix_ms;
    byId("alignment").textContent = wall()
      ? "Latest flight on each branch at " + time + " ms since Unix epoch"
      : "Active step " + step + " from each fork · select a flight to move both views";
    for (const [side, panel] of [["left", "a"], ["right", "b"]]) {
      const branch = siblings.filter(r => r.execution === byId(side).value);
      // Equal timestamps and clock corrections must never reveal a later
      // ledger event as the current state in wall-clock playback.
      const row = wall() ? branch.filter(r => r.step_aligned.step <= current.step_aligned.step
        && r.wall_aligned.at_unix_ms <= time).at(-1)
        : branch.find(r => r.step_aligned.branch_step === step);
      const box = byId(panel);
      show(box, row, "diff");
      if (row) {
        const jump = node("button", "Go to step " + row.step_aligned.step);
        jump.onclick = () => go(row.step_aligned.step - 1, "diff");
        box.append(jump);
      }
    }
  }
  function selectGroup() {
    const group = groups[byId("group").selectedIndex];
    for (const side of ["left", "right"]) {
      const select = byId(side);
      select.replaceChildren(...group.executions.map(id => new Option(id, id)));
      select.selectedIndex = side === "left" ? 0 : 1;
      select.onchange = () => {
        const other = byId(side === "left" ? "right" : "left");
        if (select.value === other.value) other.selectedIndex = select.selectedIndex === 0 ? 1 : 0;
        compare();
      };
    }
    compare();
  }
  if (groups.length) {
    byId("empty").hidden = true;
    byId("compare").hidden = false;
    groups.forEach(g => byId("group").add(new Option(g.task + " / " + g.parent + " · epoch " + g.epoch)));
    byId("group").onchange = selectGroup;
    selectGroup();
  }

  function paint(next, focus) {
    buttons[index].removeAttribute("aria-current");
    index = Math.max(0, Math.min(last, next));
    const row = rows[index];
    const clock = row.wall_aligned;
    buttons[index].setAttribute("aria-current", "true");
    const list = byId("list");
    const offset = buttons[index].getBoundingClientRect().top - list.getBoundingClientRect().top;
    if (offset < 0 || offset + buttons[index].offsetHeight > list.clientHeight) {
      list.scrollTop += offset - list.clientHeight / 2;
    }
    byId("seek").value = index;
    byId("back").disabled = index === 0;
    byId("forward").disabled = index === last;
    byId("time").textContent = "Step " + (index + 1) + " / " + rows.length
      + " · elapsed " + duration(clock.elapsed_ms) + " · interval " + duration(clock.interval_ms);
    const badge = byId("position");
    badge.className = row.checkpoint ? "saved" : "";
    badge.textContent = row.position === "restorable_checkpoint"
      ? "◆ Restorable checkpoint at export · " + row.checkpoint.label
        + " · vm.fork / vm.rollback require current runtime permission."
      : "Display-only cursor · No verified restore point here.";
    show(byId("detail"), row, focus);
    compare();
  }
  function pause() {
    clearTimeout(timer);
    timer = null;
    byId("play").disabled = last === 0;
    byId("pause").disabled = true;
  }
  function go(i, focus) {
    pause();
    paint(i, focus);
  }
  function schedule() {
    if (index === last) return pause();
    const delay = wall() ? rows[index + 1].wall_aligned.interval_ms ?? 0 : 1000;
    const due = performance.now() + delay / Number(byId("speed").value);
    function wait() {
      const remaining = due - performance.now();
      if (remaining > 0) {
        timer = setTimeout(wait, Math.min(remaining, 2147483647));
      } else {
        paint(index + 1);
        schedule();
      }
    }
    timer = setTimeout(wait, 0);
  }
  byId("play").onclick = () => {
    if (index === last) paint(0);
    byId("play").disabled = true;
    byId("pause").disabled = false;
    schedule();
  };
  byId("pause").onclick = pause;
  byId("back").onclick = () => go(index - 1);
  byId("forward").onclick = () => go(index + 1);
  byId("seek").max = last;
  byId("seek").oninput = e => go(Number(e.target.value));
  byId("mode").onchange = byId("speed").onchange = () => {
    compare();
    if (timer !== null) {
      clearTimeout(timer);
      schedule();
    }
  };
  for (const [button, key] of [["failure", "failure"], ["diff", "has_diff"]]) {
    const targets = rows.flatMap((r, i) => r[key] ? [i] : []);
    byId(button).disabled = !targets.length;
    byId(button).onclick = () => go(targets.find(i => i > index) ?? targets[0], button);
  }
  byId("edition").textContent = replay.public_mask ? "PUBLIC COPY" : "PRIVATE COPY";
  byId("head").textContent = "Spine · " + replay.spine_head + " / WAG · " + replay.wag_head;
  go(0);
})();
