(() => {
  const edition = { feed: "/feed/FEED_KEY.json" };
  document.documentElement.dataset.feed = edition.feed;
  const send = path => navigator.sendBeacon?.("/"+path+"/RECEIPT_KEY");
  const ready = () => {
    if (document.visibilityState !== "visible") return;
    document.removeEventListener("visibilitychange", ready);
    send("views");
  };
  document.addEventListener("visibilitychange", ready);
  ready();
  let active = false;
  for (const name of ["pointerdown", "keydown"]) {
    addEventListener(name, e => {
      if (!active && e.isTrusted) { active = true; send("activity"); }
    }, {passive:true});
  }
  const input = document.querySelector("#search");
  addEventListener("keydown", e => {
    if (e.key === "/" && input && e.target !== input && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      input.focus();
    }
  });
  for (const form of document.querySelectorAll("form.save")) {
    form.addEventListener("submit", async e => {
      e.preventDefault();
      const button = form.querySelector("button");
      button.disabled = true;
      try {
        const res = await fetch(form.action, {method:"POST",redirect:"manual"});
        if (res.type !== "opaqueredirect") {location.reload();return;}
        if (location.pathname === "/saved") {location.reload();return;}
        const add = form.action.endsWith("?add");
        form.action = form.action.split("?")[0] + (add ? "?remove" : "?add");
        button.setAttribute("aria-pressed", String(add));
        const count = document.querySelector("#count");
        count.textContent = Number(count.textContent) + (add ? 1 : -1);
      } catch { form.submit(); }
      finally {button.disabled = false;}
    });
  }
})();
