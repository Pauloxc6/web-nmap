(() => {
  "use strict";

  /**
   * Biblioteca de recomendações técnicas por tipo de vulnerabilidade, CVE ou serviço.
   * Cada entrada contém sugestões de ferramentas e geradores de comandos contextuais
   * (substituindo {ip}, {port}, {portNum}, {cve}, {service} e {ptr}).
   */
  const PLAYBOOKS = [
    {
      id: "ms17-010-eternalblue",
      match: ({ finding, portNum, text }) =>
        text.includes("ms17-010") ||
        text.includes("cve-2017-0143") ||
        (portNum === 445 && text.includes("eternalblue")),
      tools: [
        {
          name: "Nmap NSE (smb-vuln-ms17-010)",
          purpose: {
            pt: "Validação ativa não invasiva da presença do SMBv1 / MS17-010.",
            en: "Non-intrusive active verification of SMBv1 / MS17-010 exposure."
          }
        },
        {
          name: "Windows Update / WSUS / KB4012212+",
          purpose: {
            pt: "Aplicação de correção oficial da Microsoft e desativação do protocolo SMBv1.",
            en: "Official Microsoft patch installation and disabling the SMBv1 protocol."
          }
        },
        {
          name: "Firewall / ACL de Rede (445/tcp)",
          purpose: {
            pt: "Bloqueio imediato da porta SMB entre segmentos ou borda.",
            en: "Immediate blocking of SMB port across network segments or perimeter."
          }
        }
      ],
      commands: [
        {
          label: {
            pt: "Confirmar MS17-010 via Nmap NSE",
            en: "Verify MS17-010 via Nmap NSE"
          },
          cmd: "nmap -p {portNum} --script smb-vuln-ms17-010 {ip}"
        },
        {
          label: {
            pt: "Desativar SMBv1 no Windows (PowerShell - Admin)",
            en: "Disable SMBv1 on Windows (PowerShell - Admin)"
          },
          cmd: "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart"
        },
        {
          label: {
            pt: "Bloquear entrada na porta 445 no Linux/Firewall (iptables)",
            en: "Block inbound port 445 on Linux/Firewall (iptables)"
          },
          cmd: "sudo iptables -A INPUT -s {ip} -p tcp --dport {portNum} -j DROP"
        }
      ]
    },
    {
      id: "apache-path-traversal",
      match: ({ finding, text }) =>
        text.includes("cve-2021-41773") ||
        text.includes("cve-2021-42013") ||
        text.includes("2.4.49") ||
        text.includes("2.4.50"),
      tools: [
        {
          name: "Nmap http-enum / vulners",
          purpose: {
            pt: "Checagem de versão e exposição de diretórios/arquivos.",
            en: "Version check and directory/file exposure verification."
          }
        },
        {
          name: "Apache HTTP Server (>= 2.4.51)",
          purpose: {
            pt: "Atualização obrigatória do binário Apache e revisão de diretivas <Directory>.",
            en: "Mandatory Apache binary upgrade and review of <Directory> directives."
          }
        },
        {
          name: "ModSecurity / WAF",
          purpose: {
            pt: "Bloqueio de sequências de path traversal (%2e%2e, cgi-bin) na borda HTTP.",
            en: "Blocking path traversal sequences (%2e%2e, cgi-bin) at the HTTP edge."
          }
        }
      ],
      commands: [
        {
          label: {
            pt: "Testar leitura controlada de /etc/passwd com curl",
            en: "Test controlled read of /etc/passwd with curl"
          },
          cmd: "curl --path-as-is -s -i \"http://{ip}:{portNum}/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd\""
        },
        {
          label: {
            pt: "Atualizar Apache2 em sistemas Debian/Ubuntu",
            en: "Upgrade Apache2 on Debian/Ubuntu systems"
          },
          cmd: "sudo apt update && sudo apt install --only-upgrade apache2"
        }
      ]
    },
    {
      id: "telnet-cleartext",
      match: ({ portNum, text }) =>
        portNum === 23 || text.includes("telnet"),
      tools: [
        {
          name: "OpenSSH",
          purpose: {
            pt: "Substituição de acesso administrativo remoto em texto claro por SSH com chaves.",
            en: "Replace cleartext remote administration with key-based SSH."
          }
        },
        {
          name: "tcpdump / Wireshark",
          purpose: {
            pt: "Auditoria de tráfego para identificar sessões Telnet ativas antes do desligamento.",
            en: "Traffic auditing to identify active Telnet sessions before shutdown."
          }
        }
      ],
      commands: [
        {
          label: {
            pt: "Inspecionar banner Telnet com netcat",
            en: "Inspect Telnet banner with netcat"
          },
          cmd: "nc -v -w 3 {ip} {portNum}"
        },
        {
          label: {
            pt: "Desativar serviço Telnet no Linux (systemd)",
            en: "Disable Telnet service on Linux (systemd)"
          },
          cmd: "sudo systemctl disable --now telnet.socket telnetd.service 2>/dev/null || true"
        }
      ]
    },
    {
      id: "ftp-cleartext-or-anon",
      match: ({ portNum, text }) =>
        portNum === 21 || text.includes("ftp") || text.includes("ftp-anon"),
      tools: [
        {
          name: "Nmap ftp-anon / ftp-syst",
          purpose: {
            pt: "Verificação de login anônimo e banner do servidor FTP.",
            en: "Check for anonymous login and FTP server banner."
          }
        },
        {
          name: "SFTP (OpenSSH) / FTPS",
          purpose: {
            pt: "Migração de transferência de arquivos para canal criptografado.",
            en: "Migrate file transfers to an encrypted channel."
          }
        }
      ],
      commands: [
        {
          label: {
            pt: "Verificar FTP anônimo e banner via Nmap",
            en: "Check anonymous FTP and banner via Nmap"
          },
          cmd: "nmap -p {portNum} --script ftp-anon,ftp-syst {ip}"
        },
        {
          label: {
            pt: "Desabilitar anonymous_enable no vsftpd.conf",
            en: "Disable anonymous_enable in vsftpd.conf"
          },
          cmd: "sudo sed -i 's/^anonymous_enable=YES/anonymous_enable=NO/i' /etc/vsftpd.conf && sudo systemctl restart vsftpd"
        }
      ]
    },
    {
      id: "database-or-redis-exposed",
      match: ({ portNum, text }) =>
        [3306, 5432, 1433, 1521, 6379, 27017].includes(portNum) ||
        text.includes("redis") ||
        text.includes("postgresql") ||
        text.includes("mysql") ||
        text.includes("mongo"),
      tools: [
        {
          name: "redis-cli / psql / mysql client",
          purpose: {
            pt: "Validação de autenticação exigida e configuração de bind/rede.",
            en: "Verify authentication enforcement and bind/network configuration."
          }
        },
        {
          name: "ufw / nftables / Security Group",
          purpose: {
            pt: "Restrição de acesso ao banco/cache apenas aos IPs da camada de aplicação.",
            en: "Restrict database/cache access strictly to application tier IPs."
          }
        }
      ],
      commands: [
        {
          label: {
            pt: "Testar resposta sem autenticação no Redis (se porta 6379)",
            en: "Test unauthenticated response on Redis (if port 6379)"
          },
          cmd: "redis-cli -h {ip} -p {portNum} PING"
        },
        {
          label: {
            pt: "Restringir porta do banco a uma sub-rede confiável (ufw)",
            en: "Restrict database port to a trusted subnet (ufw)"
          },
          cmd: "sudo ufw allow from 10.10.0.0/24 to any port {portNum} proto tcp"
        }
      ]
    },
    {
      id: "http-without-https",
      match: ({ portNum, text }) =>
        portNum === 80 || text.includes("http (80)") || text.includes("http web server"),
      tools: [
        {
          name: "testssl.sh / nmap ssl-enum-ciphers",
          purpose: {
            pt: "Avaliação de TLS, cifras e redirecionamento seguro HTTP -> HTTPS.",
            en: "TLS assessment, cipher audit, and HTTP -> HTTPS redirect verification."
          }
        },
        {
          name: "Certbot / Let's Encrypt ou Reverse Proxy (nginx/Envoy)",
          purpose: {
            pt: "Provisionamento de certificado TLS e redirecionamento 301 forçado para HTTPS.",
            en: "TLS certificate provisioning and forced 301 redirect to HTTPS."
          }
        }
      ],
      commands: [
        {
          label: {
            pt: "Verificar cabeçalhos HTTP e redirecionamento com curl",
            en: "Inspect HTTP headers and redirect with curl"
          },
          cmd: "curl -ILs http://{ip}:{portNum}/ | head -n 20"
        },
        {
          label: {
            pt: "Sondar títulos e métodos HTTP com Nmap",
            en: "Probe HTTP titles and methods with Nmap"
          },
          cmd: "nmap -p {portNum} --script http-title,http-headers {ip}"
        }
      ]
    },
    {
      id: "rdp-or-vnc-exposed",
      match: ({ portNum, text }) =>
        portNum === 3389 || [5900, 5901].includes(portNum) || text.includes("rdp") || text.includes("vnc"),
      tools: [
        {
          name: "VPN Corporativa / Bastion Host / MFA",
          purpose: {
            pt: "Evitar exposição direta de área de trabalho remota na rede ou borda.",
            en: "Avoid direct remote desktop exposure on network or perimeter."
          }
        },
        {
          name: "Nmap rdp-enum-encryption / vnc-info",
          purpose: {
            pt: "Inspeção de níveis de criptografia (NLA/TLS) e autenticação.",
            en: "Inspect encryption levels (NLA/TLS) and authentication."
          }
        }
      ],
      commands: [
        {
          label: {
            pt: "Verificar criptografia RDP via Nmap",
            en: "Check RDP encryption via Nmap"
          },
          cmd: "nmap -p {portNum} --script rdp-enum-encryption {ip}"
        }
      ]
    }
  ];

  const GENERIC_FALLBACK = {
    tools: [
      {
        name: "Nmap NSE (--script vuln / vulners)",
        purpose: {
          pt: "Coleta de detalhes adicionais de versão e scripts específicos do serviço.",
          en: "Collect additional version details and service-specific NSE scripts."
        }
      },
      {
        name: "Base oficial CVE / Vendor Advisory",
        purpose: {
          pt: "Consulta do identificador ou componente afetado para patch específico.",
          en: "Look up the identifier or affected component for a vendor patch."
        }
      }
    ],
    commands: [
      {
        label: {
          pt: "Detectar versão detalhada do serviço na porta afetada",
          en: "Detect detailed service version on affected port"
        },
        cmd: "nmap -sV -p {portNum} --script vulners {ip}"
      }
    ]
  };

  /**
   * Extrai o número da porta de strings como "445/tcp" ou "80".
   */
  function extractPortNumber(portStr) {
    if (!portStr) return 0;
    const match = String(portStr).match(/(\d+)/);
    return match ? Number(match[1]) : 0;
  }

  /**
   * Substitui placeholders nos comandos gerados.
   */
  function fillTemplate(template, ctx) {
    return template
      .replace(/\{ip\}/g, ctx.ip || "TARGET_IP")
      .replace(/\{port\}/g, ctx.port || "PORT")
      .replace(/\{portNum\}/g, ctx.portNum ? String(ctx.portNum) : "PORT")
      .replace(/\{cve\}/g, ctx.cve || "CVE")
      .replace(/\{service\}/g, ctx.service || "service")
      .replace(/\{ptr\}/g, ctx.ptr || ctx.ip || "HOST");
  }

  /**
   * Gera recomendações de ferramentas e comandos para um host e uma vulnerabilidade.
   * @param {Object} host - Objeto de host normalizado pelo Nmap Visual Mapper
   * @param {Object} finding - Vulnerabilidade/alerta encontrado no host
   * @param {"pt"|"en"} lang - Idioma atual da interface
   */
  function buildRemediationPlan(host, finding, lang = "pt") {
    const safeLang = lang === "en" ? "en" : "pt";
    const portNum = extractPortNumber(finding && finding.port);
    const matchingPort = portNum && host && Array.isArray(host.ports)
      ? host.ports.find(p => Number(p.portid) === portNum)
      : null;

    const combinedText = [
      finding && finding.title,
      finding && finding.description,
      finding && finding.cve,
      finding && finding.source,
      matchingPort && matchingPort.service,
      matchingPort && matchingPort.product,
      matchingPort && matchingPort.version
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();

    const ctx = {
      ip: (host && host.ip) || "",
      ptr: (host && host.ptr) || "",
      port: (finding && finding.port) || (portNum ? `${portNum}/tcp` : ""),
      portNum: portNum || (matchingPort ? matchingPort.portid : ""),
      cve: (finding && finding.cve) || "",
      service: (matchingPort && matchingPort.service) || ""
    };

    const matchedPlaybook = PLAYBOOKS.find(pb =>
      pb.match({ finding: finding || {}, portNum, text: combinedText })
    );

    const sourcePlaybook = matchedPlaybook || GENERIC_FALLBACK;

    const tools = sourcePlaybook.tools.map(t => ({
      name: t.name,
      purpose: typeof t.purpose === "object" ? (t.purpose[safeLang] || t.purpose.pt) : t.purpose
    }));

    const commands = sourcePlaybook.commands.map(c => ({
      label: typeof c.label === "object" ? (c.label[safeLang] || c.label.pt) : c.label,
      cmd: fillTemplate(c.cmd, ctx)
    }));

    return {
      playbookId: matchedPlaybook ? matchedPlaybook.id : "generic",
      context: ctx,
      tools,
      commands
    };
  }

  /**
   * Gera um bloco HTML pronto para ser inserido nos cards de vulnerabilidade.
   */
  function renderRemediationHtml(host, finding, lang = "pt", escapeFn = s => String(s)) {
    const safeLang = lang === "en" ? "en" : "pt";
    const plan = buildRemediationPlan(host, finding, safeLang);

    const labels = safeLang === "en"
      ? {
          toolsTitle: "Recommended Tools",
          commandsTitle: "Suggested Commands",
          copyBtn: "Copy",
          copiedMsg: "Copied!"
        }
      : {
          toolsTitle: "Ferramentas Sugeridas",
          commandsTitle: "Comandos Sugeridos",
          copyBtn: "Copiar",
          copiedMsg: "Copiado!"
        };

    const toolsHtml = plan.tools
      .map(
        t => `<li><strong>${escapeFn(t.name)}</strong> — <span>${escapeFn(t.purpose)}</span></li>`
      )
      .join("");

    const commandsHtml = plan.commands
      .map(
        (c, idx) => `
          <div class="remediation-cmd-item" style="margin-top: 0.35rem;">
            <div style="display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; font-size: 0.74rem; color: var(--text-secondary); margin-bottom: 0.2rem;">
              <span>${escapeFn(c.label)}</span>
              <button type="button" class="btn-sm remediation-copy-btn" data-cmd="${escapeFn(c.cmd)}" data-idx="${idx}" style="padding: 0.15rem 0.45rem; font-size: 0.7rem;">${labels.copyBtn}</button>
            </div>
            <pre class="nse-pre" style="margin: 0;">${escapeFn(c.cmd)}</pre>
          </div>
        `
      )
      .join("");

    return `
      <div class="remediation-box" style="margin-top: 0.55rem; padding: 0.65rem 0.75rem; border-radius: var(--radius-md); background: rgba(15, 23, 42, 0.55); border: 1px solid rgba(56, 189, 248, 0.22);">
        <div style="font-size: 0.76rem; font-weight: 700; color: var(--accent-cyan); margin-bottom: 0.25rem;">${labels.toolsTitle}</div>
        <ul style="margin: 0 0 0.55rem 1.15rem; padding: 0; font-size: 0.76rem; color: var(--text-secondary);">
          ${toolsHtml}
        </ul>
        <div style="font-size: 0.76rem; font-weight: 700; color: var(--accent-emerald, #10b981); margin-bottom: 0.2rem;">${labels.commandsTitle}</div>
        ${commandsHtml}
      </div>
    `;
  }

  // Delegação global para botões de copiar comandos sugeridos
  document.addEventListener("click", event => {
    const btn = event.target.closest(".remediation-copy-btn");
    if (!btn) return;
    const cmdText = btn.getAttribute("data-cmd") || "";
    if (!cmdText) return;

    const originalText = btn.textContent;
    const markCopied = () => {
      btn.textContent = currentLangSafe() === "en" ? "Copied!" : "Copiado!";
      setTimeout(() => {
        btn.textContent = originalText;
      }, 1500);
    };

    try {
      const ta = document.createElement("textarea");
      ta.value = cmdText;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      markCopied();
    } catch (_) {
      // Ignora falhas de cópia caso o ambiente bloqueie
    }
  });

  function currentLangSafe() {
    const htmlLang = (document.documentElement.lang || "").toLowerCase();
    return htmlLang.startsWith("en") ? "en" : "pt";
  }

  // Expõe API no escopo global para integração com o main.js
  window.NmapRemediationAdvisor = {
    buildRemediationPlan,
    renderRemediationHtml
  };
})();