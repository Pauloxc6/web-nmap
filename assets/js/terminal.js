(() => {
  "use strict";

  const LANG_STORAGE_KEY = "nmap_mapper_lang";

  const SAMPLE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sS -sV -O --script vulners,smb-vuln-ms17-010,ftp-anon -oX exemplo.xml 10.10.0.0/24 172.16.20.0/24" startstr="Sun Dec 13 18:00:00 2026" version="7.95">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.10.0.15" addrtype="ipv4"/>
    <hostnames><hostname name="portal-legado01.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open" reason="syn-ack"/>
        <service name="ftp" product="vsftpd" version="2.3.4"/>
        <script id="ftp-anon" output="Anonymous FTP login allowed"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
        <script id="vulners" output="CVE-2021-41773 9.8 https://vulners.com/cve/CVE-2021-41773"/>
      </port>
    </ports>
    <os><osmatch name="Ubuntu Linux 20.04 LTS" accuracy="98"/></os>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="172.16.20.10" addrtype="ipv4"/>
    <hostnames><hostname name="filesrv-win2012.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="Windows Server 2012 R2" version="9600"/>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open" reason="syn-ack"/>
        <service name="ms-wbt-server" product="Microsoft Terminal Services"/>
      </port>
    </ports>
    <os><osmatch name="Microsoft Windows Server 2012 R2" accuracy="97"/></os>
    <hostscript>
      <script id="smb-vuln-ms17-010" output="VULNERABLE: Remote Code Execution in SMBv1 (CVE-2017-0143)"/>
    </hostscript>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="172.16.20.1" addrtype="ipv4"/>
    <hostnames><hostname name="core-rtr-vlan20.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="Cisco IOS sshd" version="2.0"/></port>
      <port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/><service name="telnet" product="Cisco IOS telnetd"/></port>
    </ports>
    <os><osmatch name="Cisco IOS 15.6 - 17.3" accuracy="94"/></os>
  </host>
</nmaprun>`;

  const state = {
    lang: "pt",
    fileName: "exemplo_scan.xml",
    hosts: [],
    history: [],
    historyIndex: -1,
  };

  let dom = {};

  /**
   * Faz o cache das referências do DOM usadas pelo terminal.
   */
  function cacheDom() {
    dom = {
      output: document.getElementById("terminalOutput"),
      form: document.getElementById("terminalForm"),
      input: document.getElementById("terminalInput"),
      statusText: document.getElementById("termStatusText"),
      xmlInput: document.getElementById("termXmlInput"),
      btnLoadXml: document.getElementById("btnTermLoadXml"),
      btnSample: document.getElementById("btnTermSample"),
      btnClear: document.getElementById("btnTermClear"),
      btnToggleLang: document.getElementById("btnToggleTermLang"),
      termLangLabel: document.getElementById("termLangLabel"),
      termBadge: document.getElementById("termBadge"),
      termSubtitle: document.getElementById("termSubtitle"),
      btnBackMapper: document.getElementById("btnBackMapper"),
      btnLegalLink: document.getElementById("btnLegalLink"),
      termHintKeys: document.getElementById("termHintKeys"),
      termFooter: document.getElementById("termFooter"),
    };
  }

  /**
   * Recupera o idioma salvo no localStorage.
   */
  function getSavedLang() {
    try {
      const saved = localStorage.getItem(LANG_STORAGE_KEY);
      if (saved === "en" || saved === "pt") {
        return saved;
      }
    } catch (_) {
      // Ignora restrições de storage
    }
    return "pt";
  }

  /**
   * Persiste o idioma escolhido no localStorage.
   */
  function saveLang(lang) {
    try {
      localStorage.setItem(LANG_STORAGE_KEY, lang);
    } catch (_) {
      // Ignora restrições de storage
    }
  }

  /**
   * Escapa caracteres especiais para exibição segura em HTML.
   */
  function escapeText(value) {
    return String(value || "").replace(/[&<>"']/g, (char) => {
      const map = {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      };
      return map[char] || char;
    });
  }

  /**
   * Extrai CVEs, alertas de scripts NSE e exposições básicas de portas abertas.
   */
  function analyzeFindings(host) {
    const findings = [];

    const inspectScript = (script, portLabel) => {
      const id = (script.id || "").toLowerCase();
      const output = script.output || "";
      const cveMatch = output.match(/(CVE-\d{4}-\d{4,7})(?:[\s\t]+(\d+\.\d+))?/i);

      if (cveMatch) {
        findings.push({
          title: `${cveMatch[1].toUpperCase()}${cveMatch[2] ? ` (CVSS ${cveMatch[2]})` : ""}`,
          cve: cveMatch[1].toUpperCase(),
          port: portLabel,
          severity: "Critical",
          description: output.trim(),
        });
        return;
      }

      if (
        id.includes("vuln") ||
        id === "ftp-anon" ||
        output.toUpperCase().includes("VULNERABLE")
      ) {
        findings.push({
          title: `NSE ${script.id}`,
          cve: "",
          port: portLabel,
          severity: "High",
          description: output.trim(),
        });
      }
    };

    host.hostScripts.forEach((script) => inspectScript(script, ""));

    host.ports.forEach((port) => {
      const portLabel = `${port.portid}/${port.protocol}`;
      port.scripts.forEach((script) => inspectScript(script, portLabel));

      if (port.state !== "open") {
        return;
      }

      const service = (port.service || "").toLowerCase();

      if (port.portid === 23 || service === "telnet") {
        findings.push({
          title: "Telnet Cleartext Exposure",
          cve: "",
          port: portLabel,
          severity: "Critical",
          description: "Cleartext Telnet service exposed",
        });
      }

      if (port.portid === 21 || service === "ftp") {
        findings.push({
          title: "FTP Cleartext Exposure",
          cve: "",
          port: portLabel,
          severity: "High",
          description: "FTP without TLS exposed",
        });
      }

      if (port.portid === 445 || service === "microsoft-ds") {
        findings.push({
          title: "SMB (445) Exposure",
          cve: "",
          port: portLabel,
          severity: "High",
          description: "SMB service exposed on network",
        });
      }

      if (port.portid === 3389 || service === "ms-wbt-server") {
        findings.push({
          title: "RDP (3389) Exposure",
          cve: "",
          port: portLabel,
          severity: "High",
          description: "Remote Desktop exposed",
        });
      }
    });

    return findings;
  }

  /**
   * Faz o parse do XML do Nmap e retorna apenas os hosts online ("up").
   */
  function parseXmlHosts(xmlText) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(xmlText, "application/xml");

    if (doc.querySelector("parsererror") || !doc.querySelector("nmaprun")) {
      throw new Error(
        state.lang === "en" ? "Invalid Nmap XML file." : "Arquivo XML do Nmap inválido."
      );
    }

    const hosts = [];

    doc.querySelectorAll("host").forEach((hostEl, index) => {
      const statusEl = hostEl.querySelector("status");
      const statusVal = statusEl ? (statusEl.getAttribute("state") || "").toLowerCase() : "";
      if (statusVal !== "up") {
        return;
      }

      const addrEl =
        hostEl.querySelector('address[addrtype="ipv4"]') || hostEl.querySelector("address");
      const ip = addrEl ? addrEl.getAttribute("addr") : `host-${index + 1}`;

      const ptrEl =
        hostEl.querySelector('hostnames hostname[type="PTR"]') ||
        hostEl.querySelector("hostnames hostname");
      const ptr = ptrEl ? ptrEl.getAttribute("name") || "" : "";

      const osEl = hostEl.querySelector("os osmatch");
      const os = osEl ? osEl.getAttribute("name") || "Unknown" : "Unknown";

      const hostScripts = Array.from(hostEl.querySelectorAll("hostscript > script")).map(
        (scriptEl) => ({
          id: scriptEl.getAttribute("id") || "script",
          output: scriptEl.getAttribute("output") || "",
        })
      );

      const ports = Array.from(hostEl.querySelectorAll("ports port")).map((portEl) => {
        const stateEl = portEl.querySelector("state");
        const serviceEl = portEl.querySelector("service");

        return {
          portid: Number(portEl.getAttribute("portid")),
          protocol: portEl.getAttribute("protocol") || "tcp",
          state: stateEl ? stateEl.getAttribute("state") || "unknown" : "unknown",
          service: serviceEl ? serviceEl.getAttribute("name") || "unknown" : "unknown",
          product: serviceEl ? serviceEl.getAttribute("product") || "" : "",
          version: serviceEl ? serviceEl.getAttribute("version") || "" : "",
          scripts: Array.from(portEl.querySelectorAll(":scope > script")).map((scriptEl) => ({
            id: scriptEl.getAttribute("id") || "script",
            output: scriptEl.getAttribute("output") || "",
          })),
        };
      });

      const hostObj = {
        ip,
        ptr,
        os,
        ports,
        hostScripts,
        vulnerabilities: [],
      };

      hostObj.vulnerabilities = analyzeFindings(hostObj);
      hosts.push(hostObj);
    });

    return hosts;
  }

  /**
   * Adiciona uma linha formatada na saída do terminal e rola até o fim.
   */
  function appendLine(text, className = "") {
    if (!dom.output) {
      return;
    }

    const lineEl = document.createElement("div");
    if (className) {
      lineEl.className = className;
    }
    lineEl.textContent = text;
    dom.output.appendChild(lineEl);
    dom.output.scrollTop = dom.output.scrollHeight;
  }

  /**
   * Atualiza a barra de status com nome do scan e quantidade de hosts online.
   */
  function updateStatusBar() {
    if (!dom.statusText) {
      return;
    }

    if (state.lang === "en") {
      dom.statusText.innerHTML = `Loaded scan: <strong>${escapeText(state.fileName)}</strong> • ${state.hosts.length} online host(s)`;
    } else {
      dom.statusText.innerHTML = `Scan carregado: <strong>${escapeText(state.fileName)}</strong> • ${state.hosts.length} host(s) online`;
    }
  }

  /**
   * Atualiza textos da interface de acordo com o idioma ativo.
   */
  function applyUiLanguage() {
    const isEn = state.lang === "en";

    document.documentElement.lang = isEn ? "en" : "pt-BR";
    document.title = isEn
      ? "Interactive Terminal — Nmap Visual Mapper"
      : "Terminal Interativo — Nmap Visual Mapper";

    if (dom.termBadge) {
      dom.termBadge.textContent = isEn ? "CLI Terminal" : "Terminal CLI";
    }
    if (dom.termSubtitle) {
      dom.termSubtitle.textContent = isEn
        ? "Local interactive console to query hosts, ports, vulnerabilities, and remediations"
        : "Console interativo local para consultar hosts, portas, vulnerabilidades e remediações";
    }
    if (dom.btnBackMapper) {
      dom.btnBackMapper.textContent = isEn ? "← Mapper" : "← Mapper";
    }
    if (dom.btnLegalLink) {
      dom.btnLegalLink.textContent = isEn ? "Terms & Privacy" : "Termos & Privacidade";
    }
    if (dom.termLangLabel) {
      dom.termLangLabel.textContent = isEn ? "EN / PT" : "PT / EN";
    }
    if (dom.btnLoadXml) {
      dom.btnLoadXml.textContent = isEn ? "Load XML" : "Carregar XML";
    }
    if (dom.btnSample) {
      dom.btnSample.textContent = isEn ? "Use Sample" : "Usar Exemplo";
    }
    if (dom.btnClear) {
      dom.btnClear.textContent = isEn ? "Clear Screen" : "Limpar Tela";
    }
    if (dom.termHintKeys) {
      dom.termHintKeys.textContent = isEn
        ? "↑ / ↓ history • Enter runs"
        : "↑ / ↓ histórico • Enter executa";
    }
    if (dom.input) {
      dom.input.placeholder = isEn
        ? "Type a command (e.g. help, hosts, inspect 10.10.0.15, vulns, advise 172.16.20.10)..."
        : "Digite um comando (ex: help, hosts, inspect 10.10.0.15, vulns, advise 172.16.20.10)...";
    }
    if (dom.termFooter) {
      dom.termFooter.innerHTML = isEn
        ? 'Nmap Visual Mapper — 100% client-side interactive terminal. Use only on authorized networks and systems. · <a href="legal.html" style="color: var(--accent-cyan);">Terms of Use &amp; Privacy</a>'
        : 'Nmap Visual Mapper — Terminal interativo 100% client-side. Use apenas em redes e sistemas autorizados. · <a href="legal.html" style="color: var(--accent-cyan);">Termos de Uso &amp; Privacidade</a>';
    }

    updateStatusBar();
  }

  /**
   * Exibe a lista de comandos suportados no terminal.
   */
  function printHelp() {
    if (state.lang === "en") {
      appendLine("Available commands:", "term-line-ok");
      appendLine("  help              Show this command reference");
      appendLine("  hosts             List online hosts, PTR, OS, open ports, and alerts");
      appendLine("  inspect <ip>      Show full details, ports, and alerts for <ip>");
      appendLine("  vulns             List all detected vulnerabilities/alerts across hosts");
      appendLine("  ports <port>      Find online hosts with <port> open");
      appendLine("  advise <ip>       Generate suggested tools and commands for <ip> findings");
      appendLine("  lang <pt|en>      Switch and save language preference");
      appendLine("  clear             Clear terminal output");
    } else {
      appendLine("Comandos disponíveis:", "term-line-ok");
      appendLine("  help              Exibe esta lista de comandos");
      appendLine("  hosts             Lista hosts online, PTR, SO, portas abertas e alertas");
      appendLine("  inspect <ip>      Mostra detalhes, portas e alertas de <ip>");
      appendLine("  vulns             Lista vulnerabilidades/alertas encontrados nos hosts");
      appendLine("  ports <porta>     Busca hosts online com a <porta> aberta");
      appendLine("  advise <ip>       Gera ferramentas e comandos sugeridos para os achados de <ip>");
      appendLine("  lang <pt|en>      Alterna e salva o idioma da interface");
      appendLine("  clear             Limpa a tela do terminal");
    }
  }

  /**
   * Executa um comando digitado ou acionado pelos botões rápidos.
   */
  function executeCommand(rawCmd) {
    const trimmed = String(rawCmd || "").trim();
    if (!trimmed) {
      return;
    }

    state.history.push(trimmed);
    state.historyIndex = state.history.length;
    appendLine(`nmap-mapper> ${trimmed}`, "term-line-cmd");

    const parts = trimmed.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    const arg = parts.slice(1).join(" ").trim();

    if (cmd === "help" || cmd === "?") {
      printHelp();
      return;
    }

    if (cmd === "clear") {
      if (dom.output) {
        dom.output.innerHTML = "";
      }
      return;
    }

    if (cmd === "lang") {
      if (arg === "en" || arg === "pt") {
        state.lang = arg;
        saveLang(arg);
        applyUiLanguage();
        appendLine(
          state.lang === "en" ? "Language set to EN." : "Idioma definido para PT.",
          "term-line-ok"
        );
      } else {
        appendLine("Usage: lang <pt|en>", "term-line-warn");
      }
      return;
    }

    if (cmd === "hosts") {
      if (!state.hosts.length) {
        appendLine(
          state.lang === "en" ? "No online hosts loaded." : "Nenhum host online carregado.",
          "term-line-warn"
        );
        return;
      }

      state.hosts.forEach((host) => {
        const openList =
          host.ports
            .filter((port) => port.state === "open")
            .map((port) => `${port.portid}/${port.service}`)
            .join(", ") || "-";

        appendLine(
          `${host.ip} | PTR: ${host.ptr || "-"} | OS: ${host.os} | Open: [${openList}] | Alerts: ${host.vulnerabilities.length}`,
          host.vulnerabilities.length ? "term-line-warn" : "term-line-ok"
        );
      });
      return;
    }

    if (cmd === "inspect") {
      if (!arg) {
        appendLine("Usage: inspect <ip>", "term-line-warn");
        return;
      }

      const host = state.hosts.find((item) => item.ip === arg);
      if (!host) {
        appendLine(
          state.lang === "en" ? `Host not found: ${arg}` : `Host não encontrado: ${arg}`,
          "term-line-err"
        );
        return;
      }

      appendLine(`IP: ${host.ip} | PTR: ${host.ptr || "-"} | OS: ${host.os}`, "term-line-ok");
      host.ports.forEach((port) => {
        appendLine(
          `  ${port.portid}/${port.protocol} [${port.state}] ${port.service} ${port.product} ${port.version}`
        );
      });
      host.vulnerabilities.forEach((vuln) => {
        appendLine(
          `  ! [${vuln.severity}] ${vuln.title} (${vuln.port || "host"})`,
          "term-line-err"
        );
      });
      return;
    }

    if (cmd === "vulns") {
      let count = 0;

      state.hosts.forEach((host) => {
        host.vulnerabilities.forEach((vuln) => {
          count += 1;
          appendLine(
            `[${vuln.severity}] ${host.ip}${host.ptr ? ` (${host.ptr})` : ""} -> ${vuln.title} ${vuln.port ? `[${vuln.port}]` : ""}`,
            "term-line-warn"
          );
        });
      });

      if (!count) {
        appendLine(
          state.lang === "en" ? "No vulnerabilities found." : "Nenhuma vulnerabilidade encontrada.",
          "term-line-ok"
        );
      }
      return;
    }

    if (cmd === "ports") {
      const targetPort = Number(arg);
      if (!targetPort) {
        appendLine("Usage: ports <number>", "term-line-warn");
        return;
      }

      const matches = state.hosts.filter((host) =>
        host.ports.some((port) => port.portid === targetPort && port.state === "open")
      );

      if (!matches.length) {
        appendLine(
          state.lang === "en"
            ? `No online hosts with open port ${targetPort}.`
            : `Nenhum host online com a porta ${targetPort} aberta.`,
          "term-line-muted"
        );
        return;
      }

      matches.forEach((host) => {
        const port = host.ports.find((item) => item.portid === targetPort);
        appendLine(
          `${host.ip} (${host.ptr || "-"}) -> ${port.portid}/${port.protocol} ${port.service} ${port.product} ${port.version}`,
          "term-line-ok"
        );
      });
      return;
    }

    if (cmd === "advise") {
      if (!arg) {
        appendLine("Usage: advise <ip>", "term-line-warn");
        return;
      }

      const host = state.hosts.find((item) => item.ip === arg);
      if (!host) {
        appendLine(
          state.lang === "en" ? `Host not found: ${arg}` : `Host não encontrado: ${arg}`,
          "term-line-err"
        );
        return;
      }

      if (!host.vulnerabilities.length) {
        appendLine(
          state.lang === "en" ? `No findings for ${host.ip}.` : `Sem achados para ${host.ip}.`,
          "term-line-muted"
        );
        return;
      }

      if (!window.NmapRemediationAdvisor) {
        appendLine("Remediation advisor not available.", "term-line-err");
        return;
      }

      host.vulnerabilities.forEach((vuln) => {
        const plan = window.NmapRemediationAdvisor.buildRemediationPlan(host, vuln, state.lang);
        appendLine(`Finding: ${vuln.title} (${vuln.port || "host"})`, "term-line-warn");
        plan.tools.forEach((tool) => {
          appendLine(`  Tool: ${tool.name} - ${tool.purpose}`);
        });
        plan.commands.forEach((commandItem) => {
          appendLine(`  Cmd (${commandItem.label}): ${commandItem.cmd}`, "term-line-ok");
        });
      });
      return;
    }

    appendLine(
      state.lang === "en"
        ? `Unknown command: ${cmd}. Type "help".`
        : `Comando desconhecido: ${cmd}. Digite "help".`,
      "term-line-err"
    );
  }

  /**
   * Carrega um conteúdo XML no estado do terminal.
   */
  function loadXmlContent(xmlText, name) {
    try {
      state.hosts = parseXmlHosts(xmlText);
      state.fileName = name;
      updateStatusBar();
      appendLine(
        state.lang === "en"
          ? `Loaded "${name}" (${state.hosts.length} online host(s)). Type "hosts" or "vulns".`
          : `Carregado "${name}" (${state.hosts.length} host(s) online). Digite "hosts" ou "vulns".`,
        "term-line-ok"
      );
    } catch (err) {
      appendLine(err.message, "term-line-err");
    }
  }

  /**
   * Registra todos os eventos de teclado, formulário e botões do terminal.
   */
  function bindEvents() {
    if (dom.form && dom.input) {
      dom.form.addEventListener("submit", (event) => {
        event.preventDefault();
        const value = dom.input.value;
        dom.input.value = "";
        executeCommand(value);
      });

      dom.input.addEventListener("keydown", (event) => {
        if (event.key === "ArrowUp") {
          event.preventDefault();
          if (state.history.length > 0) {
            state.historyIndex = Math.max(0, state.historyIndex - 1);
            dom.input.value = state.history[state.historyIndex] || "";
          }
        } else if (event.key === "ArrowDown") {
          event.preventDefault();
          if (state.history.length > 0) {
            state.historyIndex = Math.min(state.history.length, state.historyIndex + 1);
            dom.input.value = state.history[state.historyIndex] || "";
          }
        }
      });
    }

    document.querySelectorAll(".term-quick-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const command = btn.getAttribute("data-cmd") || "";
        executeCommand(command);
        if (dom.input) {
          dom.input.focus();
        }
      });
    });

    if (dom.btnLoadXml && dom.xmlInput) {
      dom.btnLoadXml.addEventListener("click", () => dom.xmlInput.click());
      dom.xmlInput.addEventListener("change", (event) => {
        const file = event.target.files && event.target.files[0];
        if (!file) {
          return;
        }
        const reader = new FileReader();
        reader.onload = (ev) => loadXmlContent(ev.target.result, file.name);
        reader.readAsText(file);
        event.target.value = "";
      });
    }

    if (dom.btnSample) {
      dom.btnSample.addEventListener("click", () => {
        loadXmlContent(SAMPLE_XML, "exemplo_scan.xml");
      });
    }

    if (dom.btnClear) {
      dom.btnClear.addEventListener("click", () => {
        if (dom.output) {
          dom.output.innerHTML = "";
        }
      });
    }

    if (dom.btnToggleLang) {
      dom.btnToggleLang.addEventListener("click", () => {
        state.lang = state.lang === "pt" ? "en" : "pt";
        saveLang(state.lang);
        applyUiLanguage();
      });
    }
  }

  /**
   * Inicializa o terminal após o carregamento do DOM.
   */
  function initTerminal() {
    cacheDom();
    state.lang = getSavedLang();
    bindEvents();
    applyUiLanguage();
    loadXmlContent(SAMPLE_XML, "exemplo_scan.xml");
    printHelp();
    if (dom.input) {
      dom.input.focus();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initTerminal);
  } else {
    initTerminal();
  }
})();