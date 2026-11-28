(() => {
  "use strict";

  const state = {
    mode: "file",
    selectedFile: null,
    currentReview: null,
    filter: "all",
  };

  const els = {
    tabs: Array.from(document.querySelectorAll(".tab-btn")),
    panels: {
      file: document.getElementById("panel-upload"),
      url: document.getElementById("panel-url"),
      text: document.getElementById("panel-text"),
    },
    form: document.getElementById("review-form"),
    fileInput: document.getElementById("file-input"),
    dropzone: document.getElementById("dropzone"),
    dropzoneTitle: document.getElementById("dropzone-title"),
    dropzoneHint: document.getElementById("dropzone-hint"),
    urlInput: document.getElementById("url-input"),
    titleInput: document.getElementById("title-input"),
    textInput: document.getElementById("text-input"),
    analyzeBtn: document.getElementById("analyze-btn"),
    analyzeBtnLabel: document.getElementById("analyze-btn-label"),
    formError: document.getElementById("form-error"),

    historyToggle: document.getElementById("history-toggle"),
    historyDrawer: document.getElementById("history-drawer"),
    historyClose: document.getElementById("history-close"),
    historyList: document.getElementById("history-list"),
    historyCount: document.getElementById("history-count"),

    emptyState: document.getElementById("empty-state"),
    loadingState: document.getElementById("loading-state"),
    loadingTitle: document.getElementById("loading-title"),
    reportView: document.getElementById("report-view"),

    docTypeBadge: document.getElementById("doc-type-badge"),
    readTimeBadge: document.getElementById("read-time-badge"),
    wordCountBadge: document.getElementById("word-count-badge"),
    reportTitle: document.getElementById("report-title"),
    reportSource: document.getElementById("report-source"),
    scoreGrade: document.getElementById("score-grade"),
    scoreNumber: document.getElementById("score-number"),
    scoreVerdict: document.getElementById("score-verdict"),
    warningsBox: document.getElementById("warnings-box"),
    discoveredBox: document.getElementById("discovered-box"),
    discoveredLinks: document.getElementById("discovered-links"),

    summaryParagraphs: document.getElementById("summary-paragraphs"),
    findingsSummaryCounts: document.getElementById("findings-summary-counts"),
    categoryBars: document.getElementById("category-bars"),
    keyFacts: document.getElementById("key-facts"),
    findingsList: document.getElementById("findings-list"),
    filterBtns: Array.from(document.querySelectorAll(".filter-btn")),
    textPreview: document.getElementById("text-preview"),
    copySummaryBtn: document.getElementById("copy-summary-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
  };

  function showError(msg) {
    if (!msg) {
      els.formError.classList.add("hidden");
      els.formError.textContent = "";
      return;
    }
    els.formError.textContent = msg;
    els.formError.classList.remove("hidden");
  }

  function setLoading(isLoading, label = "Reviewing policy...") {
    els.analyzeBtn.disabled = isLoading;
    els.analyzeBtnLabel.textContent = isLoading ? "Reviewing..." : "Summarize Policy";
    if (isLoading) {
      els.loadingTitle.textContent = label;
      els.emptyState.classList.add("hidden");
      els.reportView.classList.add("hidden");
      els.loadingState.classList.remove("hidden");
    } else {
      els.loadingState.classList.add("hidden");
    }
  }

  function switchTab(mode) {
    state.mode = mode;
    showError("");
    els.tabs.forEach((btn) => {
      const active = btn.dataset.mode === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    Object.entries(els.panels).forEach(([key, panel]) => {
      panel.classList.toggle("hidden", key !== mode);
    });
  }

  function toggleHistory(forceOpen) {
    const isOpen = typeof forceOpen === "boolean"
      ? forceOpen
      : els.historyDrawer.classList.contains("hidden");
    els.historyDrawer.classList.toggle("hidden", !isOpen);
    els.historyToggle.setAttribute("aria-expanded", String(isOpen));
  }

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("Could not read selected file."));
      reader.readAsDataURL(file);
    });
  }

  async function apiRequest(url, options = {}) {
    const resp = await fetch(url, options);
    const json = await resp.json();
    if (!resp.ok || json.error) {
      throw new Error(json.error || `Request failed (${resp.status})`);
    }
    return json.data;
  }

  async function submitAnalysis(payload, loadingLabel) {
    showError("");
    setLoading(true, loadingLabel);
    try {
      const review = await apiRequest("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      renderReport(review);
      await loadHistory();
    } catch (err) {
      showError(err.message);
      if (!state.currentReview) {
        els.emptyState.classList.remove("hidden");
      } else {
        els.reportView.classList.remove("hidden");
      }
    } finally {
      setLoading(false);
    }
  }

  function formatSeverityLabel(sev) {
    if (sev === "high") return "Red Flag";
    if (sev === "medium") return "Watchout";
    return "Good Sign";
  }

  function scoreColor(score) {
    if (score >= 72) return "#10b981";
    if (score >= 55) return "#f59e0b";
    return "#f43f5e";
  }

  function renderFindings() {
    const review = state.currentReview;
    if (!review) return;

    const filtered = review.findings.filter(
      (f) => state.filter === "all" || f.severity === state.filter
    );

    els.findingsList.replaceChildren();
    if (filtered.length === 0) {
      const empty = document.createElement("p");
      empty.className = "state-sub";
      empty.textContent = "No clauses matched this filter.";
      els.findingsList.appendChild(empty);
      return;
    }

    filtered.forEach((item) => {
      const card = document.createElement("article");
      card.className = "finding-card";

      const top = document.createElement("div");
      top.className = "finding-top";

      const title = document.createElement("span");
      title.className = "finding-title";
      title.textContent = item.title;

      const tag = document.createElement("span");
      tag.className = `sev-tag tag-${item.severity}`;
      tag.textContent = `${formatSeverityLabel(item.severity)} · ${item.category}`;

      top.append(title, tag);

      const meaning = document.createElement("p");
      meaning.className = "finding-meaning";
      meaning.textContent = item.plain_meaning;

      card.append(top, meaning);

      (item.evidence || []).forEach((quote) => {
        const q = document.createElement("blockquote");
        q.className = "evidence-quote";
        q.textContent = `"${quote}"`;
        card.appendChild(q);
      });

      els.findingsList.appendChild(card);
    });
  }

  function renderReport(review) {
    state.currentReview = review;
    state.filter = "all";
    els.filterBtns.forEach((b) => b.classList.toggle("active", b.dataset.filter === "all"));

    els.emptyState.classList.add("hidden");
    els.loadingState.classList.add("hidden");
    els.reportView.classList.remove("hidden");

    els.docTypeBadge.textContent = review.document_type;
    els.readTimeBadge.textContent = `${review.counts.estimated_read_minutes} min read`;
    els.wordCountBadge.textContent = `${Number(review.counts.word_count).toLocaleString()} words`;
    els.reportTitle.textContent = review.title;
    els.reportSource.textContent = review.source_label;

    els.scoreGrade.textContent = review.grade;
    els.scoreGrade.className = `grade-letter grade-${review.grade}`;
    els.scoreNumber.textContent = `${review.overall_score}/100`;
    els.scoreVerdict.textContent = review.verdict;

    if (review.warnings && review.warnings.length > 0) {
      els.warningsBox.textContent = review.warnings.join(" ");
      els.warningsBox.classList.remove("hidden");
    } else {
      els.warningsBox.classList.add("hidden");
    }

    els.discoveredLinks.replaceChildren();
    if (review.discovered_links && review.discovered_links.length > 0) {
      review.discovered_links.forEach((link) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "discovered-btn";
        btn.textContent = `${link.label} (${link.kind})`;
        btn.title = link.url;
        btn.addEventListener("click", () => {
          switchTab("url");
          els.urlInput.value = link.url;
          submitAnalysis({ mode: "url", url: link.url, auto_discover: false }, `Fetching ${link.label}...`);
        });
        els.discoveredLinks.appendChild(btn);
      });
      els.discoveredBox.classList.remove("hidden");
    } else {
      els.discoveredBox.classList.add("hidden");
    }

    els.summaryParagraphs.replaceChildren();
    const paras = review.summary_paragraphs && review.summary_paragraphs.length
      ? review.summary_paragraphs
      : [{ heading: "Summary", verdict: review.verdict, tone: "neutral", text: review.executive_summary }];

    paras.forEach((p) => {
      const card = document.createElement("div");
      card.className = `summary-para-card tone-${p.tone || "neutral"}`;

      const head = document.createElement("div");
      head.className = "summary-para-head";

      const h4 = document.createElement("h4");
      h4.textContent = p.heading;

      const pill = document.createElement("span");
      pill.className = `para-pill pill-${p.tone || "neutral"}`;
      pill.textContent = p.verdict;

      head.append(h4, pill);

      const body = document.createElement("p");
      body.textContent = p.text;

      card.append(head, body);
      els.summaryParagraphs.appendChild(card);
    });

    els.findingsSummaryCounts.textContent =
      `${review.counts.high} red flags · ${review.counts.medium} watchouts · ${review.counts.positive} good`;

    els.categoryBars.replaceChildren();
    Object.entries(review.category_scores || {}).forEach(([cat, val]) => {
      const card = document.createElement("div");
      card.className = "cat-card";

      const top = document.createElement("div");
      top.className = "cat-top";
      const nameSpan = document.createElement("span");
      nameSpan.textContent = cat;
      const valSpan = document.createElement("span");
      valSpan.textContent = `${val}/100`;
      top.append(nameSpan, valSpan);

      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = "bar-fill";
      fill.style.width = `${val}%`;
      fill.style.background = scoreColor(val);
      track.appendChild(fill);

      card.append(top, track);
      els.categoryBars.appendChild(card);
    });

    const factLabels = {
      last_updated: "Last Updated",
      contact_email: "Contact Email",
      governing_law: "Governing Law",
      minimum_age: "Minimum Age",
    };
    const factEntries = Object.entries(review.key_facts || {});
    els.keyFacts.replaceChildren();
    if (factEntries.length > 0) {
      factEntries.forEach(([k, v]) => {
        const box = document.createElement("div");
        box.className = "fact-item";
        const dt = document.createElement("dt");
        dt.textContent = factLabels[k] || k;
        const dd = document.createElement("dd");
        dd.textContent = v;
        box.append(dt, dd);
        els.keyFacts.appendChild(box);
      });
      els.keyFacts.classList.remove("hidden");
    } else {
      els.keyFacts.classList.add("hidden");
    }

    renderFindings();
    els.textPreview.textContent = review.text_preview || "";
  }

  function buildMarkdownSummary(review) {
    const paraBlocks = (review.summary_paragraphs || []).flatMap((p) => [
      `### ${p.heading} (${p.verdict})`,
      p.text,
      "",
    ]);
    const lines = [
      `# ${review.title} — Policy Review`,
      `- **Type:** ${review.document_type}`,
      `- **Grade:** ${review.grade} (${review.overall_score}/100 — ${review.verdict})`,
      `- **Source:** ${review.source_label}`,
      "",
      "## 4-Paragraph Short Summary",
      ...(paraBlocks.length ? paraBlocks : [review.executive_summary, ""]),
      "## Findings",
      ...(review.findings || []).map(
        (f) => `### ${f.title} (${formatSeverityLabel(f.severity)})\n${f.plain_meaning}\n` +
          (f.evidence || []).map((q) => `> "${q}"`).join("\n")
      ),
    ];
    return lines.join("\n");
  }

  async function loadHistory() {
    try {
      const items = await apiRequest("/api/reviews");
      els.historyCount.textContent = String(items.length);
      els.historyList.replaceChildren();

      if (items.length === 0) {
        const empty = document.createElement("li");
        empty.className = "state-sub";
        empty.textContent = "No reviews saved yet.";
        els.historyList.appendChild(empty);
        return;
      }

      items.forEach((item) => {
        const li = document.createElement("li");
        li.className = "history-item";

        const openBtn = document.createElement("button");
        openBtn.type = "button";
        openBtn.className = "history-open";
        const t = document.createElement("div");
        t.className = "history-title";
        t.textContent = item.title;
        const s = document.createElement("div");
        s.className = "history-sub";
        s.textContent = `${item.document_type} · ${item.overall_score}/100`;
        openBtn.append(t, s);
        openBtn.addEventListener("click", async () => {
          try {
            const full = await apiRequest(`/api/reviews/${item.id}`);
            renderReport(full);
            toggleHistory(false);
          } catch (err) {
            showError(err.message);
          }
        });

        const grade = document.createElement("span");
        grade.className = `history-grade grade-${item.grade}`;
        grade.textContent = item.grade;

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "history-del";
        delBtn.title = "Delete review";
        delBtn.setAttribute("aria-label", `Delete ${item.title}`);
        delBtn.textContent = "×";
        delBtn.addEventListener("click", async () => {
          try {
            await apiRequest(`/api/reviews/${item.id}`, { method: "DELETE" });
            await loadHistory();
          } catch (err) {
            showError(err.message);
          }
        });

        li.append(openBtn, grade, delBtn);
        els.historyList.appendChild(li);
      });
    } catch (_) {
      // Non-fatal
    }
  }

  els.tabs.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.mode));
  });

  els.historyToggle.addEventListener("click", () => toggleHistory());
  els.historyClose.addEventListener("click", () => toggleHistory(false));

  function setSelectedFile(file) {
    state.selectedFile = file || null;
    if (file) {
      els.dropzoneTitle.textContent = file.name;
      els.dropzoneHint.textContent = `${(file.size / 1024).toFixed(1)} KB ready`;
    } else {
      els.dropzoneTitle.textContent = "Drop a Terms or Privacy Policy file, or click to browse";
      els.dropzoneHint.textContent = "PDF, DOCX, HTML, TXT, MD, RTF · up to 10 MB";
    }
  }

  els.fileInput.addEventListener("change", (e) => {
    setSelectedFile(e.target.files[0]);
    showError("");
  });

  ["dragenter", "dragover"].forEach((ev) => {
    els.dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      els.dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((ev) => {
    els.dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      els.dropzone.classList.remove("dragover");
    });
  });

  els.dropzone.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      setSelectedFile(file);
      showError("");
    }
  });

  els.form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (state.mode === "file") {
      if (!state.selectedFile) {
        showError("Please choose or drop a file first.");
        return;
      }
      try {
        const content_base64 = await readFileAsBase64(state.selectedFile);
        await submitAnalysis(
          { mode: "file", filename: state.selectedFile.name, content_base64 },
          `Reviewing ${state.selectedFile.name}...`
        );
      } catch (err) {
        showError(err.message);
      }
    } else if (state.mode === "url") {
      const url = els.urlInput.value.trim();
      if (!url) {
        showError("Please enter a website URL.");
        return;
      }
      await submitAnalysis({ mode: "url", url }, `Fetching ${url}...`);
    } else {
      const text = els.textInput.value.trim();
      if (text.length < 40) {
        showError("Please paste at least 40 characters of policy text.");
        return;
      }
      await submitAnalysis(
        { mode: "text", title: els.titleInput.value.trim(), text },
        "Reviewing policy text..."
      );
    }
  });

  els.filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      state.filter = btn.dataset.filter;
      els.filterBtns.forEach((b) => b.classList.toggle("active", b === btn));
      renderFindings();
    });
  });

  els.copySummaryBtn.addEventListener("click", async () => {
    if (!state.currentReview) return;
    const text = buildMarkdownSummary(state.currentReview);
    try {
      await navigator.clipboard.writeText(text);
      els.copySummaryBtn.textContent = "Copied";
      setTimeout(() => {
        els.copySummaryBtn.textContent = "Copy Summary";
      }, 1500);
    } catch (_) {
      showError("Clipboard permission denied. Use Export .md instead.");
    }
  });

  els.exportMdBtn.addEventListener("click", () => {
    if (!state.currentReview) return;
    const md = buildMarkdownSummary(state.currentReview);
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    const safeName = state.currentReview.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    a.download = `${safeName || "policy"}-summary.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  loadHistory();
})();
