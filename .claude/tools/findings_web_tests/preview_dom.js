const writes = [];
let timers = [], timerId = 0, parseCount = 0;

function el(tag, attrs = {}, kids = []) {
  const data = { ...attrs };
  const base = {
    localName: tag, attributes: [], childNodes: kids, parentNode: null, form: null,
    hidden: Object.hasOwn(data, "hidden"), value: "", defaultValue: "", textContent: "", dataset: {},
    getAttribute(name) { return Object.hasOwn(data, name) ? data[name] : null; },
    hasAttribute(name) { return Object.hasOwn(data, name); },
    setAttribute(name, value) { data[name] = String(value); writes.push(String(value)); this.sync(); },
    removeAttribute(name) { delete data[name]; this.sync(); },
    sync() {
      this.attributes = Object.keys(data).map(name => ({ name }));
      this.hidden = Object.hasOwn(data, "hidden");
      this.dataset = {};
      for (const [key, value] of Object.entries(data)) if (key.startsWith("data-"))
        this.dataset[key.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = value;
    },
    matches(selector) {
      if (selector === "*") return true;
      if (selector === "textarea") return this.localName === "textarea";
      if (selector === "div.preview") return this.localName === "div" && (data.class || "").split(/\s+/).includes("preview");
      if (selector === ".preview") return (data.class || "").split(/\s+/).includes("preview");
      if (selector === ".sheet") return (data.class || "").split(/\s+/).includes("sheet");
      if (selector === ".tam") return (data.class || "").split(/\s+/).includes("tam");
      if (selector === "[data-fila]") return Object.hasOwn(data, "data-fila");
      if (selector === "[data-md-bar]") return Object.hasOwn(data, "data-md-bar");
      if (selector === "form#borrador") return this.localName === "form" && data.id === "borrador";
      return false;
    },
    closest(selector) {
      for (let node = this; node; node = node.parentNode) if (node.matches(selector)) return node;
      return null;
    },
    querySelectorAll(selector) {
      const found = [];
      const visit = node => {
        for (const child of node.childNodes || []) {
          if (child.matches(selector)) found.push(child);
          visit(child);
        }
      };
      visit(this);
      return found;
    },
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; },
    append(...nodes) { for (const node of nodes) { node.parentNode = proxy; this.childNodes.push(node); } },
    prepend(...nodes) { for (const node of nodes) { node.parentNode = proxy; this.childNodes.unshift(node); } },
    after() {}, before() {}, replaceWith(node) { this.replaced = node; this.replaceCount = (this.replaceCount || 0) + 1; },
    setRangeText(value) { writes.push(String(value)); this.value += value; },
    focus() {}, requestSubmit(button) { this.requests = (this.requests || []).concat([button]); },
    addEventListener() {}, remove() { this.removed = true; }
  };
  const proxy = new Proxy(base, {
    set(target, key, value) {
      if (key === "textContent" || key === "value") writes.push(String(value));
      target[key] = value;
      return true;
    }
  });
  base.sync();
  for (const child of kids) child.parentNode = proxy;
  return proxy;
}

function candidate(variant) {
  let root = el("div", { class: "preview sheet" });
  if (variant === "wrong-root") root = el("section", { class: "preview sheet" });
  if (["bad-svg", "bad-math", "bad-template"].includes(variant)) {
    const tag = variant.slice(4);
    root = el("div", { class: "preview sheet" }, [el("div", {}, [el("div", {}, [el(tag)])])]);
  }
  if (["bad-attr", "bad-style", "bad-href", "bad-srcset"].includes(variant)) {
    const attr = { "bad-attr": "onerror", "bad-style": "style", "bad-href": "href", "bad-srcset": "srcset" }[variant];
    root = el("div", { class: "preview sheet", [attr]: "x" });
  }
  if (variant === "bad-id1") root = el("div", { class: "preview sheet" }, [el("p", { id: "borrador" })]);
  if (variant === "bad-id2") root = el("div", { class: "preview sheet" }, [el("p", { id: "captura" })]);
  if (variant === "bad-fragment") root = el("div", { class: "preview sheet" }, [el("p", { "data-fragmento": "/x" })]);
  if (variant === "bad-input") root = el("div", { class: "preview sheet" }, [el("input", { type: "text", form: "borrador" })]);
  if (variant === "bad-size") root = el("div", { class: "preview sheet" }, [
    el("div", { class: "tam" }, [el("input", {
      type: "radio", form: "borrador", name: "xtamano-" + "a".repeat(64) + "y", value: "grande"
    })])
  ]);
  if (variant === "bad-img") root = el("div", { class: "preview sheet" }, [el("img", { src: "x" })]);
  if (variant === "bad-svg-img") root = el("div", { class: "preview sheet" }, [el("img", { src: "data:image/svg+xml;base64,AAAA" })]);
  return root;
}

const notice = text => { const node = el("p", { hidden: "" }); node.textContent = text; return node; };
async function one(config, action) {
  for (const key of Object.keys(L)) delete L[key];
  writes.length = 0;
  timers = [];
  timerId = 0;
  parseCount = 0;
  const fetches = [], responses = [...(config.responses || [])];
  let replacements = 0;
  const old = el("div", { class: "preview sheet", ...(config.paused ? { "data-pausa": "" } : {}) });
  old.replaceWith = () => { replacements++; };
  const paper = el("div", { class: "paper" }, [old]);
  const pane = el("section", { id: "vista-previa" }, [paper]);
  pane.querySelector = selector => selector === "div.preview" ? old : selector === ".paper" ? paper : null;
  paper.querySelector = selector => selector === ".sheet" ? old : null;
  const editor = el("form", { id: config.template ? "plantilla" : "borrador" });
  editor.body = "synthetic=one";
  editor.elements = [];
  editor.requestSubmit = button => { editor.requests = (editor.requests || []).concat([button]); };
  const trigger = el("button", { "data-fragmento": "/w/synthetic/reporte/fragmento" });
  trigger.form = editor;
  trigger.value = "previsualizar";
  const area = el("textarea");
  area.form = editor;
  area.value = "synthetic prose";
  area.defaultValue = area.value;
  area.selectionEnd = area.value.length;
  const language = el("select"), back = el("input");
  if (config.template) {
    language.form = editor;
    language.defaultValue = "es";
    language.value = "en";
    editor.elements = [area, language];
    back.value = "/plantillas/editar/demo?fuente=editor";
  }
  const row = el("div", { "data-fila": "" }, [area]);
  row.querySelector = selector => selector === "textarea" ? area : selector === "[data-md-bar]" ? bar : null;
  area.parentNode = row;
  const bar = el("div", { "data-md-bar": "" });
  bar.after = () => {};
  const picks = [el("select"), el("select", {}, [el("option", {value: "b".repeat(64)})])];
  for (const pick of picks) {
    pick.options = pick.childNodes;
    pick.parentNode = el("span", pick.options.length ? {} : {hidden: ""});
  }
  const capture = config.capture ? el("form", {
    id: "captura", "data-max-bytes": "1000", "data-antes": "![Captura](captura:",
    "data-despues": ")", action: "/w/synthetic/reporte/captura"
  }) : null;
  const capNotes = {
    fallo: notice("fallo"), subiendo: notice("subiendo"), hecho: notice("hecho"),
    f1: notice("f1"), f2: notice("f2"), f3: notice("f3"), f4: notice("f4")
  };
  const capBlock = el("div", { "data-captura-avisos": "" });
  capBlock.querySelector = selector => {
    const match = selector.match(/data-captura="([^"]+)/);
    return match ? capNotes[match[1]] : null;
  };
  capBlock.querySelectorAll = () => Object.values(capNotes);
  capBlock.after = () => {};
  const vp = { fallo: notice("fallo"), viejo: notice("viejo"), pausa: notice("pausa") };
  const updating = notice("actualizando"), said = notice("estado"), dirty = notice("sucio"), saving = notice("guardando");
  const selectors = {
    'select[form="plantilla"][name="idioma"]': config.template ? language : null,
    "form#borrador, form#plantilla": config.preview === false ? null : editor,
    "button[data-fragmento]": config.preview === false ? null : trigger,
    "[data-estado-actualizando]": updating,
    '[data-aviso-vp="fallo"]': vp.fallo, '[data-aviso-vp="viejo"]': vp.viejo,
    '[data-aviso-vp="pausa"]': vp.pausa, ".top .estado": said,
    "[data-estado-sucio]": dirty, "[data-estado-guardando]": saving,
    "[data-captura-avisos]": capBlock
  };
  document.querySelector = selector => selectors[selector] || null;
  document.querySelectorAll = selector => selector === "[data-md-bar] .md-cap select" && capture ? picks
    : config.template && selector.includes('[name="volver"]') ? [back]
    : selector === "[data-fila]" && config.preview !== false ? [row] : [];
  document.getElementById = id => id === "vista-previa" ? pane
    : id === (config.template ? "plantilla" : "borrador") && config.preview !== false ? editor : id === "captura" ? capture : null;
  if (config.layout) {
    const layout = config.layout, col = el("details"), box = el("div");
    col.open = true;
    col.parentNode = {parentNode: {clientWidth: 1400}, getBoundingClientRect: () => ({width: 500})};
    selectors["[data-divisor]"] = el("div");
    selectors["[data-editor-abrir]"] = el("button");
    selectors[".editor-body"] = box;
    const get = document.getElementById, query = document.querySelectorAll;
    document.getElementById = id => id === "editor" ? col : get(id);
    document.querySelectorAll = s => s === ".editor-body details" ? layout.panels : query(s);
    global.sessionStorage = layout.storage;
    location.hash = layout.returning ? "#vista-previa" : "";
    if (layout.returning) editor.setAttribute("data-sin-guardar", "");
    box.scrollTop = layout.returning ? 0 : 907;
    layout.box = box;
  }
  document.createElement = tag => el(tag);
  document.addEventListener = (name, handler) => { (L[name] = L[name] || []).push(handler); };
  global.AbortSignal = { timeout: ms => ({ ms }) };
  global.FormData = class {
    constructor(form, submitter) { this.form = form; this.submitter = submitter; this.body = form.body || ""; }
    append(name, value) { this.file = [name, value]; }
    [Symbol.iterator]() { return new URLSearchParams(this.body).entries(); }
  };
  global.DOMParser = class {
    parseFromString() {
      parseCount++;
      const root = candidate(config.tree || "good"), bodyChildren = [root];
      root.replaceWith = old.replaceWith;
      if (config.tree === "second") bodyChildren.push(el("p"));
      return { head: { childNodes: config.tree === "head" ? [el("title")] : [] }, body: { childNodes: bodyChildren, firstElementChild: root } };
    }
  };
  global.fetch = async (url, options) => {
    fetches.push([url, options]);
    const response = responses.shift() || { status: 200, type: "text/html; charset=utf-8", body: "<div></div>" };
    if (response.throw) throw Error("synthetic transport");
    config.tree = response.tree || config.tree;
    return { status: response.status, headers: { get: name => name === "Content-Type" ? response.type : null }, text: async () => response.body || "" };
  };
  global.setTimeout = (fn, ms) => { const id = ++timerId; timers.push({ id, fn, ms }); return id; };
  global.clearTimeout = id => { timers = timers.filter(timer => timer.id !== id); };
  global.setInterval = () => 1;
  global.clearInterval = () => {};
  vm.runInThisContext(source);
  const settle = async () => { for (let i = 0; i < 12; i++) await Promise.resolve(); await new Promise(resolve => setImmediate(resolve)); };
  const submit = async (form = editor, submitter = trigger) => {
    const event = { target: form, submitter, defaultPrevented: false, prevents: 0,
      preventDefault() { this.defaultPrevented = true; this.prevents++; } };
    for (const handler of L.submit || []) handler(event);
    await settle();
    return event;
  };
  const input = async (target = area) => { for (const handler of L.input || []) handler({ target }); await settle(); };
  const paste = async (types = ["Files"]) => {
    const event = { target: area, clipboardData: { types, files: [{ name: "x.png", type: "image/png", size: 8 }] },
      defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const handler of L.paste || []) handler(event);
    await settle();
    return event;
  };
  const flush = async () => { const pending = timers.splice(0); for (const timer of pending) timer.fn(); await settle(); };
  return action({ fetches, submit, input, paste, flush, editor, area, picks, language, paper, back, replaceCount: () => replacements,
    parseCount: () => parseCount, vp, capNotes, writes, notices: [...Object.values(vp), ...Object.values(capNotes)] });
}

const rows = [
  () => one({ tree: "good" }, async c => { await c.submit(); return c.fetches.length === 1 && c.replaceCount() === 1; }),
  () => one({ template: true }, async c => {
    await c.input(c.language);
    if (c.replaceCount() !== 1 || c.editor.hasAttribute("data-sin-guardar") || c.paper.getAttribute("lang") !== "en"
        || c.back.getAttribute("value") !== "/plantillas/editar/demo?fuente=editor&idioma=en") return false;
    c.area.value = "edited";
    c.language.value = "es";
    await c.input(c.language);
    return c.replaceCount() === 2 && c.editor.hasAttribute("data-sin-guardar") && c.paper.getAttribute("lang") === "es";
  }),
  () => one({ responses: [{ status: 200, type: "text/plain", body: "<div></div>" }] }, async c => {
    await c.submit(); return c.fetches.length === 1 && c.replaceCount() === 0 && !c.vp.fallo.hidden;
  }),
  () => one({ responses: [{ status: 201, type: "text/html; charset=utf-8" }] }, async c => {
    await c.submit(); return c.fetches.length === 1 && c.replaceCount() === 0;
  }),
  async () => {
    for (const tree of ["wrong-root", "second", "head"]) if (!await one({ tree, responses: [{ status: 200, type: "text/html; charset=utf-8" }] }, async c => {
      await c.submit(); return c.fetches.length === 1 && c.parseCount() === 1 && c.replaceCount() === 0;
    })) return false;
    return true;
  },
  async () => {
    for (const tree of ["bad-svg", "bad-math", "bad-template"]) if (!await one({ tree, responses: [{ status: 200, type: "text/html; charset=utf-8" }] }, async c => {
      await c.submit(); return c.fetches.length === 1 && c.parseCount() === 1 && c.replaceCount() === 0;
    })) return false;
    return true;
  },
  async () => {
    for (const tree of ["bad-attr", "bad-style", "bad-href", "bad-srcset"]) if (!await one({ tree, responses: [{ status: 200, type: "text/html; charset=utf-8" }] }, async c => {
      await c.submit(); return c.fetches.length === 1 && c.parseCount() === 1 && c.replaceCount() === 0;
    })) return false;
    return true;
  },
  async () => {
    for (const tree of ["bad-id1", "bad-id2", "bad-fragment"]) if (!await one({ tree, responses: [{ status: 200, type: "text/html; charset=utf-8" }] }, async c => {
      await c.submit(); return c.fetches.length === 1 && c.parseCount() === 1 && c.replaceCount() === 0;
    })) return false;
    return true;
  },
  async () => {
    for (const tree of ["bad-input", "bad-size"]) if (!await one({ tree, responses: [{ status: 200, type: "text/html; charset=utf-8" }] }, async c => {
      await c.submit(); return c.fetches.length === 1 && c.parseCount() === 1 && c.replaceCount() === 0;
    })) return false;
    return true;
  },
  async () => {
    for (const tree of ["bad-img", "bad-svg-img"]) if (!await one({ tree, responses: [{ status: 200, type: "text/html; charset=utf-8" }] }, async c => {
      await c.submit(); return c.fetches.length === 1 && c.parseCount() === 1 && c.replaceCount() === 0;
    })) return false;
    return true;
  },
  () => one({ responses: [{ status: 409 }, { status: 409 }], paused: true }, async c => {
    await c.submit(); const clickResubmits = (c.editor.requests || []).length;
    await c.input(); await c.flush();
    return c.fetches.length === 2 && clickResubmits === 1 && (c.editor.requests || []).length === 1 && !c.vp.viejo.hidden;
  }),
  () => one({ responses: [{ status: 422 }], paused: true }, async c => {
    await c.input(); await c.flush(); return c.fetches.length === 1 && c.notices.every(note => note.hidden);
  }),
  () => one({ responses: [{ throw: true }] }, async c => {
    await c.submit(); return c.fetches.length === 1 && !c.vp.fallo.hidden && (c.editor.requests || []).length === 0;
  }),
  async () => {
    const memory = new Map();
    const layout = { panels: [{open: true}, {open: false}], storage: {
      getItem: key => memory.get(key) || null, setItem: (key, value) => memory.set(key, value)
    }};
    if (!await one({ layout }, async c => {
      await c.submit();
      if (memory.size !== 0) return false;
      layout.panels.reverse();  // take the order at submission, after dragging a section
      const same = await c.submit();
      return same.prevents === 0 && c.fetches.length === 1 &&
        memory.get("editor:") === '{"w":0,"c":0,"p":{"open":[0,1],"y":907}}';
    })) return false;
    layout.returning = true;
    layout.panels = [{open: true}, {open: false}];
    return one({ layout }, () => !layout.panels[0].open && layout.panels[1].open &&
      layout.box.scrollTop === 907 && memory.get("editor:") === '{"w":0,"c":0}');
  },
  () => one({ responses: [{ status: 200, type: "text/html; charset=utf-8" }] }, async c => {
    const other = el("form", { "data-espera": "", "data-tope": "2" }), field = el("input"), note = el("p");
    field.disabled = false; other.elements = [field]; note.textContent = "idle";
    other.querySelector = selector => selector === ".hint" ? note : null;
    await c.submit(other, el("button")); await c.flush();
    const armed = field.disabled && other.hasAttribute("data-espera");
    await c.submit();
    const intact = field.disabled && note.hasAttribute("role");
    const duplicate = await c.submit(other, el("button"));
    return armed && intact && duplicate.defaultPrevented && c.fetches.length === 1;
  }),
  async () => {
    for (const body of ["a".repeat(63), "A".repeat(64)]) if (!await one({ capture: true, responses: [{ status: 200, type: "text/plain", body }] }, async c => {
      await c.paste(); return c.fetches.length === 1 && c.area.value === "synthetic prose" && c.picks[0].parentNode.hidden && !c.picks[0].options.length;
    })) return false;
    return true;
  },
  () => one({ capture: true }, async c => {
    const event = await c.paste(["Files", "text/plain"]); return c.fetches.length === 0 && !event.defaultPrevented;
  }),
  async () => {
    const body = "a".repeat(64), upload = {status: 200, type: "text/plain", body};
    return one({capture: true, responses: [upload, upload]}, async c => {
      await c.paste();
      await c.paste();
      return c.fetches.length === 2 && c.area.value === "synthetic prose" + ("![Captura](captura:" + body + ")").repeat(2)
        && c.picks.every((pick, i) => !pick.parentNode.hidden && pick.options.length === i + 1
          && pick.options[i].getAttribute("value") === body && pick.options[i].textContent === "Captura " + (i + 1));
    });
  },
  () => one({ preview: false, capture: false }, async c => {
    await c.input(); await c.submit(el("form"), el("button")); await c.paste(); return c.fetches.length === 0;
  }),
  () => one({ capture: true, responses: [{ status: 422, type: "text/plain", body: "MARKER-CAPTURE-UNKNOWN" }] }, async c => {
    await c.paste(); return c.fetches.length === 1 && !c.capNotes.fallo.hidden && !c.writes.some(value => value.includes("MARKER-CAPTURE-UNKNOWN"));
  }),
  () => one({ responses: [{ status: 409, type: "text/plain", body: "MARKER-FRAGMENT-UNKNOWN" }, { status: 409, type: "text/plain", body: "MARKER-FRAGMENT-UNKNOWN" }], paused: true }, async c => {
    await c.submit(); await c.input(); await c.flush();
    return c.fetches.length === 2 && !c.vp.viejo.hidden && !c.writes.some(value => value.includes("MARKER-FRAGMENT-UNKNOWN"));
  }),
  () => one({ responses: [{ status: 409 }, { status: 200, type: "text/html; charset=utf-8" }] }, async c => {
    await c.submit(); const resubmits = (c.editor.requests || []).length; await c.submit();
    return resubmits === 1 && c.fetches.length === 2 && c.replaceCount() === 1;
  })
];
(async () => {
  const out = [];
  for (let index = 0; index < rows.length; index++) {
    try { out.push([index + 1, !!(await rows[index]())]); }
    catch (error) { out.push([index + 1, false, "error " + error.message]); }
  }
  console.log(JSON.stringify(out));
})().catch(error => { console.log(JSON.stringify({ fatal: error.stack })); process.exitCode = 1; });
