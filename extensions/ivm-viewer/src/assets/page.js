"use strict";
// Everything can be read without this. It shows one view at a time, puts times into the
// reader's zone, and brings news without taking anybody's place away.
(() => {
  const $ = (q, from = document) => from.querySelector(q);
  const $$ = (q, from = document) => [...from.querySelectorAll(q)];
  const root = document.documentElement;
  const aside = new Map();

  const localTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
  function dress(from) {
    for (const t of $$("time", from)) {
      const at = new Date(t.dateTime);
      if (isNaN(at)) continue;
      t.title = t.textContent;
      t.textContent = localTime.format(at);
    }
    for (const box of $$("[data-atom]", from)) box.checked = aside.has(box.dataset.atom);
  }

  function open(view) {
    for (const v of $$(".view")) v === view ? v.removeAttribute("hidden") : v.setAttribute("hidden", "until-found");
    for (const a of $$(".bar nav a")) {
      if (a.hash === "#" + view.id) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
  }

  function go(scroll = true) {
    const id = decodeURIComponent(location.hash.slice(1)) || "now";
    const target = document.getElementById(id) || $("#now");
    const view = target.closest(".view") || $("#now");
    open(view);
    if (!scroll) return;
    if (target === view) return void scrollTo(0, 0);
    if (target.tagName === "LI" || target.closest("details")) {
      for (let d = target.closest("details"); d; d = d.parentElement.closest("details")) d.open = true;
    }
    target.scrollIntoView({ block: "start" });
    if (target.hasAttribute("tabindex")) target.focus({ preventScroll: true });
  }

  function filter() {
    const field = $("#filter");
    if (!field) return;
    const words = field.value.toLowerCase().split(/\s+/).filter(Boolean);
    let found = 0;
    for (const task of $$(".task")) {
      const head = $$("h2, .tag, .objective, .line", task).map((e) => e.textContent).join(" ").toLowerCase();
      task.hidden = !words.every((w) => head.includes(w));
      found += !task.hidden;
    }
    $("#none").hidden = found > 0 || !words.length;
  }

  function brief() {
    const text = [...aside.values()].join("\n");
    if (!$("#brief")) return;
    $("#brief").value = text && `Sealed experience set aside from ${$(".ledger").title}\n\n${text}`;
    $("#brief-full").hidden = !text;
    $("#brief-empty").hidden = !!text;
  }

  async function copy(button) {
    const text = button.dataset.copy ?? $("#" + button.dataset.copyFrom).value;
    const before = button.textContent;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Select it and copy by hand";
    }
    setTimeout(() => (button.textContent = before), 2000);
  }

  document.addEventListener("click", (e) => {
    const button = e.target.closest("[data-copy], [data-copy-from]");
    if (button) copy(button);
    // Going to where one already is should still go there.
    const link = e.target.closest("a[href^='#']");
    if (link && (link.hash || link.getAttribute("href")) === location.hash) go();
  });
  document.addEventListener("input", (e) => {
    if (e.target.id === "filter") filter();
    const { atom, brief: words } = e.target.dataset;
    if (atom) {
      e.target.checked ? aside.set(atom, words) : aside.delete(atom);
      brief();
    }
  });
  document.addEventListener("beforematch", (e) => {
    const view = e.target.closest(".view");
    if (view) open(view);
  }, true);
  addEventListener("hashchange", () => go());

  dress(document);
  go(!!location.hash);

  if (root.dataset.mode !== "live") return;
  const pulse = $("#pulse");
  const news = $("#news");
  const say = (state, words) => {
    pulse.dataset.state = state;
    if (pulse.textContent !== words) pulse.textContent = words;
  };
  let wanted = root.dataset.revision;
  let busy = false;

  // Nobody is interrupted who has begun to read.
  const isReading = () =>
    scrollY !== 0 || !getSelection()?.isCollapsed ||
    (document.activeElement && document.activeElement !== document.body);

  async function bring(manual = false) {
    if (!manual && isReading()) { news.hidden = false; return; }
    if (busy) return;
    busy = true;
    try {
      const reply = await fetch("/", { cache: "no-store" });
      if (!reply.ok) throw new Error(reply.status);
      const page = new DOMParser().parseFromString(await reply.text(), "text/html");
      if (!manual && isReading()) { news.hidden = false; return; }
      const states = new Map($$("details[id]").map((d) => [d.id, d.open]));
      const words = $("#filter")?.value;
      const at = scrollY;
      for (const d of $$("details[id]", page)) if (states.has(d.id)) d.open = states.get(d.id);
      $("main").replaceWith(document.adoptNode($("main", page)));
      $("#trust").replaceWith(document.adoptNode($("#trust", page)));
      $("footer").replaceWith(document.adoptNode($("footer", page)));
      root.dataset.revision = page.documentElement.dataset.revision;
      dress(document);
      go(false);
      if (words) $("#filter").value = words;
      filter();
      brief();
      scrollTo(0, at);
      news.hidden = true;
      say("live", "Live");
    } catch {
      say("lost", "Could not refresh");
    } finally {
      busy = false;
    }
    if (wanted !== root.dataset.revision) {
      if (isReading()) news.hidden = false;
      else setTimeout(bring, 1000);
    }
  }

  news.addEventListener("click", () => bring(true));
  const source = new EventSource("/events");
  source.addEventListener("revision", (e) => {
    wanted = e.data;
    say("live", "Live");
    if (wanted === root.dataset.revision) news.hidden = true;
    else if (isReading()) news.hidden = false;
    else bring();
  });
  source.addEventListener("error", () => say("lost", "Not connected"));
})();
