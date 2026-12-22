PG.send({ type: "status" }).then((s) => {
    const info = document.getElementById("modelInfo");
    if (!s || s.error) return;
    info.className = "model " + (s.ai ? "ok" : "warn");
    info.textContent = s.ai ? `AI model loaded: ${s.model.terms.toLocaleString()} words` : "Rules only: no AI model installed yet";
  });
