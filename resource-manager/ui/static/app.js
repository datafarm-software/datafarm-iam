// Moving devices: tick them, press Move, tap a node in the tree, confirm.
(() => {
  const form = document.getElementById("move-form");
  if (!form) return;
  const tree = document.querySelector(".tree");
  const boxes = [...form.querySelectorAll('input[name="device_id"]')];
  const all = document.getElementById("select-all");
  const start = document.getElementById("move-start");
  const banner = document.getElementById("move-banner");
  const dialog = document.getElementById("move-dialog");
  const confirmButton = document.getElementById("move-confirm");
  let wasOpen = null; // tree state to restore; non-null while choosing

  const ticked = () => boxes.filter((b) => b.checked);
  const what = () => {
    const t = ticked();
    if (t.length !== 1) return `${t.length} devices`;
    const label = t[0].closest("label");
    return label.querySelector(".device-name, code").textContent;
  };

  function update() {
    const n = ticked().length;
    start.hidden = n === 0;
    start.textContent = `Move (${n})`;
    all.checked = n === boxes.length;
    all.indeterminate = n > 0 && n < boxes.length;
    if (wasOpen && n === 0) stop();
    else if (wasOpen) banner.querySelector("span").textContent = `Choose a destination for ${what()}`;
  }

  function begin() {
    const nodes = [...tree.querySelectorAll("details")];
    wasOpen = new Map(nodes.map((d) => [d, d.open]));
    nodes.forEach((d) => (d.open = true));
    document.body.classList.add("moving");
    banner.hidden = false;
    update();
    tree.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function stop() {
    if (!wasOpen) return;
    wasOpen.forEach((open, d) => (d.open = open));
    wasOpen = null;
    document.body.classList.remove("moving");
    banner.hidden = true;
  }

  // The nearest node at or above `link` that is a Keycloak organization: its
  // name, and the part of the tree it covers.
  function organization(link) {
    for (let el = link.closest("details, .leaf"); el && tree.contains(el); el = el.parentElement.closest("details")) {
      const label = el.matches("details") ? el.querySelector(":scope > summary") : el;
      if (label.querySelector(".org")) return { name: label.querySelector("a").textContent, scope: el };
    }
    return null;
  }

  function ask(destination) {
    const source = tree.querySelector("a.sel");
    const from = organization(source);
    const to = organization(destination);
    const warnings = [];
    if (from && !from.scope.contains(destination)) warnings.push(`Users at ${from.name} will lose access.`);
    if (to && !to.scope.contains(source)) warnings.push(`Users at ${to.name} will gain access.`);
    document.getElementById("move-question").textContent =
      `Move ${what()} from ${source.textContent} to ${destination.textContent}?`;
    document.getElementById("move-warning").textContent = warnings.join(" ");
    form.elements.to.value = destination.getAttribute("href").split("/").pop();
    confirmButton.disabled = false;
    dialog.showModal();
  }

  form.addEventListener("change", (e) => {
    if (e.target === all) boxes.forEach((b) => (b.checked = all.checked));
    update();
  });
  start.addEventListener("click", begin);
  document.getElementById("move-cancel").addEventListener("click", stop);
  document.getElementById("move-back").addEventListener("click", () => dialog.close());
  confirmButton.addEventListener("click", () => {
    confirmButton.disabled = true; // one submission per confirmation
    form.submit();
  });
  // While choosing, tapping a node picks it instead of opening it.
  tree.addEventListener("click", (e) => {
    const link = e.target.closest("a");
    if (!wasOpen || !link) return;
    e.preventDefault();
    if (!link.classList.contains("sel")) ask(link);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !dialog.open) stop();
  });
  // Browsers restore ticks when navigating back.
  window.addEventListener("pageshow", update);
  update();
})();
