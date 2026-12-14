(() => {
  "use strict";

  /* ======================================================================
     1. ESTADO GLOBAL DA APLICAÇÃO
     ====================================================================== */
  const state = {
    scanInfo: {
      scanner: "Nmap",
      args: "",
      startStr: "",
      version: "",
      hasTraceroute: false,
      fileName: ""
    },
    allHostsCount: 0,
    offlineHostsCount: 0,
    hosts: [], // Apenas hosts com status === "up"
    filteredHosts: [],
    searchTerm: "",
    deviceTypeFilter: "all",
    severityFilter: "all",
    portStateFilter: "all",
    onlyVulnerable: false,
    activeTab: "tab-topology",
    selectedNodeId: null,
    diffBaselineXml: "",
    diffBaselineName: "",
    diffTargetXml: "",
    diffTargetName: ""
  };

  /* ======================================================================
     2. XML DE EXEMPLO EMBUTIDO (HOSTS UP E DOWN, PTR, SCRIPTS NSE E CVEs)
     ====================================================================== */
  const SAMPLE_NMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS -sV -O --traceroute --script vulners,smb-vuln-ms17-010,ftp-anon,http-title -oX auditoria_rede.xml 10.10.0.0/24 172.16.20.0/24" start="1734123600" startstr="Sun Dec 13 18:00:00 2026" version="7.95">
  <scaninfo type="syn" protocol="tcp" numservices="1000"/>

  <!-- Host Offline 1 (Deve ser ocultado automaticamente) -->
  <host starttime="1734123600" endtime="1734123601">
    <status state="down" reason="no-response" reason_ttl="0"/>
    <address addr="10.10.0.2" addrtype="ipv4"/>
  </host>

  <!-- Host Offline 2 (Deve ser ocultado automaticamente) -->
  <host starttime="1734123600" endtime="1734123601">
    <status state="down" reason="no-response" reason_ttl="0"/>
    <address addr="172.16.20.200" addrtype="ipv4"/>
  </host>

  <!-- Host 1: Gateway / Firewall de Borda -->
  <host starttime="1734123601" endtime="1734123615">
    <status state="up" reason="echo-reply" reason_ttl="64"/>
    <address addr="10.10.0.1" addrtype="ipv4"/>
    <address addr="00:1B:21:8A:4F:01" addrtype="mac" vendor="Intel Corporate"/>
    <hostnames>
      <hostname name="fw-edge.corp.local" type="PTR"/>
      <hostname name="gateway-borda" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu Linux"><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe></service></port>
      <port protocol="tcp" portid="53"><state state="open" reason="syn-ack"/><service name="domain" product="Unbound" version="1.19.0"/></port>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.24.0" tunnel="ssl"/></port>
    </ports>
    <os>
      <osmatch name="Linux 5.15 - 6.1 (OpenWrt / Debian)" accuracy="96">
        <osclass type="firewall" vendor="Linux" osfamily="Linux" osgen="6.X" accuracy="96"><cpe>cpe:/o:linux:linux_kernel:6.1</cpe></osclass>
      </osmatch>
    </os>
    <uptime seconds="1483200" lastboot="Thu Nov 26 14:00:00 2026"/>
    <distance value="1"/>
    <tcpsequence index="261" difficulty="Good luck!"/>
    <trace port="443" proto="tcp">
      <hop ttl="1" ipaddr="10.10.0.1" rtt="0.45" host="fw-edge.corp.local"/>
    </trace>
  </host>

  <!-- Host 2: Servidor Web Legado com FTP Anônimo e Apache desatualizado (vulners) -->
  <host starttime="1734123602" endtime="1734123620">
    <status state="up" reason="syn-ack" reason_ttl="63"/>
    <address addr="10.10.0.15" addrtype="ipv4"/>
    <address addr="52:54:00:A1:12:15" addrtype="mac" vendor="QEMU Virtual NIC"/>
    <hostnames><hostname name="portal-legado01.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open" reason="syn-ack"/>
        <service name="ftp" product="vsftpd" version="2.3.4"/>
        <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)&#10;drwxr-xr-x    2 0        0            4096 Nov 12 09:14 backups_internos"/>
        <script id="vulners" output="&#10;  cpe:/a:vsftpd:vsftpd:2.3.4: &#10;    &#9;CVE-2011-2523&#9;10.0&#9;https://vulners.com/cve/CVE-2011-2523"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.49"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service>
        <script id="http-title" output="Intranet Corporativa - Painel Administrativo"/>
        <script id="vulners" output="&#10;  cpe:/a:apache:http_server:2.4.49: &#10;    &#9;CVE-2021-41773&#9;7.5&#9;https://vulners.com/cve/CVE-2021-41773&#10;    &#9;CVE-2021-42013&#9;9.8&#9;https://vulners.com/cve/CVE-2021-42013"/>
      </port>
    </ports>
    <os>
      <osmatch name="Ubuntu Linux 20.04 LTS (Linux 5.4)" accuracy="98">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="98"><cpe>cpe:/o:linux:linux_kernel:5.4</cpe></osclass>
      </osmatch>
    </os>
    <uptime seconds="622080" lastboot="Sun Dec 06 13:12:00 2026"/>
    <distance value="2"/>
    <trace port="80" proto="tcp">
      <hop ttl="1" ipaddr="10.10.0.1" rtt="0.42" host="fw-edge.corp.local"/>
      <hop ttl="2" ipaddr="10.10.0.15" rtt="1.15" host="portal-legado01.corp.local"/>
    </trace>
  </host>

  <!-- Host 3: Servidor de Aplicação & Redis Exposto -->
  <host starttime="1734123603" endtime="1734123622">
    <status state="up" reason="syn-ack" reason_ttl="63"/>
    <address addr="10.10.0.22" addrtype="ipv4"/>
    <address addr="52:54:00:A1:12:22" addrtype="mac" vendor="QEMU Virtual NIC"/>
    <hostnames><hostname name="app-cache02.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.2p1"/></port>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="Envoy Proxy" version="1.28" tunnel="ssl"/></port>
      <port protocol="tcp" portid="6379"><state state="open" reason="syn-ack"/><service name="redis" product="Redis key-value store" version="7.2.4"/></port>
    </ports>
    <os><osmatch name="Debian GNU/Linux 12 (bookworm)" accuracy="95"/></os>
    <uptime seconds="315000" lastboot="Wed Dec 10 02:30:00 2026"/>
    <distance value="2"/>
    <trace port="443" proto="tcp">
      <hop ttl="1" ipaddr="10.10.0.1" rtt="0.44" host="fw-edge.corp.local"/>
      <hop ttl="2" ipaddr="10.10.0.22" rtt="1.28" host="app-cache02.corp.local"/>
    </trace>
  </host>

  <!-- Host 4: Roteador Core da VLAN Interna (Com Telnet legado) -->
  <host starttime="1734123604" endtime="1734123625">
    <status state="up" reason="echo-reply" reason_ttl="254"/>
    <address addr="172.16.20.1" addrtype="ipv4"/>
    <hostnames><hostname name="core-rtr-vlan20.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="Cisco IOS sshd" version="2.0"/></port>
      <port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/><service name="telnet" product="Cisco IOS telnetd"/></port>
      <port protocol="tcp" portid="161"><state state="filtered" reason="no-response"/><service name="snmp"/></port>
    </ports>
    <os><osmatch name="Cisco IOS 15.6 - 17.3" accuracy="94"/></os>
    <distance value="2"/>
    <trace port="22" proto="tcp">
      <hop ttl="1" ipaddr="10.10.0.1" rtt="0.41" host="fw-edge.corp.local"/>
      <hop ttl="2" ipaddr="172.16.20.1" rtt="1.85" host="core-rtr-vlan20.corp.local"/>
    </trace>
  </host>

  <!-- Host 5: Servidor Windows Legado com EternalBlue (MS17-010) -->
  <host starttime="1734123605" endtime="1734123635">
    <status state="up" reason="syn-ack" reason_ttl="126"/>
    <address addr="172.16.20.10" addrtype="ipv4"/>
    <address addr="00:50:56:94:22:10" addrtype="mac" vendor="VMware"/>
    <hostnames><hostname name="filesrv-win2012.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="135"><state state="open" reason="syn-ack"/><service name="msrpc" product="Microsoft Windows RPC"/></port>
      <port protocol="tcp" portid="139"><state state="open" reason="syn-ack"/><service name="netbios-ssn" product="Microsoft Windows netbios-ssn"/></port>
      <port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" product="Windows Server 2012 R2 Standard 9600 microsoft-ds"/></port>
      <port protocol="tcp" portid="3389"><state state="open" reason="syn-ack"/><service name="ms-wbt-server" product="Microsoft Terminal Services"/></port>
    </ports>
    <os>
      <osmatch name="Microsoft Windows Server 2012 R2" accuracy="97">
        <osclass type="general purpose" vendor="Microsoft" osfamily="Windows" osgen="2012" accuracy="97"><cpe>cpe:/o:microsoft:windows_server_2012:r2</cpe></osclass>
      </osmatch>
    </os>
    <uptime seconds="2592000" lastboot="Fri Nov 13 18:00:00 2026"/>
    <distance value="3"/>
    <hostscript>
      <script id="smb-os-discovery" output="&#10;  OS: Windows Server 2012 R2 Standard 9600 (Windows Server 2012 R2 Standard 6.3)&#10;  Computer name: FILESRV-WIN2012&#10;  Domain name: corp.local&#10;  System time: 2026-12-13T18:00:12-03:00"/>
      <script id="smb-vuln-ms17-010" output="&#10;  VULNERABLE:&#10;  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)&#10;    State: VULNERABLE&#10;    IDs:  CVE:CVE-2017-0143&#10;    Risk factor: HIGH&#10;      A critical remote code execution vulnerability exists in Microsoft SMBv1 servers (ms17-010).&#10;    References:&#10;      https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-0143"/>
    </hostscript>
    <trace port="445" proto="tcp">
      <hop ttl="1" ipaddr="10.10.0.1" rtt="0.41" host="fw-edge.corp.local"/>
      <hop ttl="2" ipaddr="172.16.20.1" rtt="1.90" host="core-rtr-vlan20.corp.local"/>
      <hop ttl="3" ipaddr="172.16.20.10" rtt="2.45" host="filesrv-win2012.corp.local"/>
    </trace>
  </host>

  <!-- Host 6: Banco de Dados PostgreSQL -->
  <host starttime="1734123606" endtime="1734123638">
    <status state="up" reason="syn-ack" reason_ttl="62"/>
    <address addr="172.16.20.25" addrtype="ipv4"/>
    <hostnames><hostname name="db-postgres01.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.0p1"/></port>
      <port protocol="tcp" portid="5432"><state state="open" reason="syn-ack"/><service name="postgresql" product="PostgreSQL DB" version="16.2"/></port>
    </ports>
    <os><osmatch name="Red Hat Enterprise Linux 9.3" accuracy="95"/></os>
    <distance value="3"/>
    <trace port="5432" proto="tcp">
      <hop ttl="1" ipaddr="10.10.0.1" rtt="0.40" host="fw-edge.corp.local"/>
      <hop ttl="2" ipaddr="172.16.20.1" rtt="1.88" host="core-rtr-vlan20.corp.local"/>
      <hop ttl="3" ipaddr="172.16.20.25" rtt="2.62" host="db-postgres01.corp.local"/>
    </trace>
  </host>

  <!-- Host 7: Servidor Hardened (Sem vulnerabilidades detectadas) -->
  <host starttime="1734123608" endtime="1734123645">
    <status state="up" reason="echo-reply" reason_ttl="62"/>
    <address addr="172.16.20.99" addrtype="ipv4"/>
    <hostnames><hostname name="vault-bkp.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="filtered" reason="no-response"/><service name="ssh"/></port>
      <port protocol="tcp" portid="443"><state state="filtered" reason="no-response"/><service name="https"/></port>
    </ports>
    <os><osmatch name="Linux 6.x (Hardened)" accuracy="88"/></os>
    <distance value="3"/>
    <trace port="22" proto="tcp">
      <hop ttl="1" ipaddr="10.10.0.1" rtt="0.42" host="fw-edge.corp.local"/>
      <hop ttl="2" ipaddr="172.16.20.1" rtt="1.91" host="core-rtr-vlan20.corp.local"/>
      <hop ttl="3" ipaddr="172.16.20.99" rtt="2.80" host="vault-bkp.corp.local"/>
    </trace>
  </host>
</nmaprun>`;

  /* ======================================================================
     3. REFERÊNCIAS DO DOM
     ====================================================================== */
  const dom = {
    fileInput: document.getElementById("xmlFileInput"),
    btnSelectFile: document.getElementById("btnSelectFile"),
    btnLoadSample: document.getElementById("btnLoadSample"),
    btnToggleLang: document.getElementById("btnToggleLang"),
    langBadge: document.getElementById("langBadge"),
    dropzone: document.getElementById("dropzone"),
    dropzoneTitle: document.getElementById("dropzoneTitle"),
    dropzoneSubtitle: document.getElementById("dropzoneSubtitle"),
    scanMetaInfo: document.getElementById("scanMetaInfo"),
    dashboardContent: document.getElementById("dashboardContent"),

    statActiveHosts: document.getElementById("statActiveHosts"),
    statOfflineHidden: document.getElementById("statOfflineHidden"),
    statOpenPorts: document.getElementById("statOpenPorts"),
    statTotalVulns: document.getElementById("statTotalVulns"),
    statVulnHostsCount: document.getElementById("statVulnHostsCount"),
    statUniqueServices: document.getElementById("statUniqueServices"),

    tabBtns: document.querySelectorAll(".tab-btn"),
    tabPanels: document.querySelectorAll(".tab-panel"),
    searchInput: document.getElementById("searchInput"),
    deviceTypeFilter: document.getElementById("deviceTypeFilter"),
    severityFilter: document.getElementById("severityFilter"),
    btnFilterVulnOnly: document.getElementById("btnFilterVulnOnly"),
    portStateFilter: document.getElementById("portStateFilter"),
    btnClearFilters: document.getElementById("btnClearFilters"),

    topologyContainer: document.getElementById("topologyContainer"),
    canvas: document.getElementById("topologyCanvas"),
    canvasTooltip: document.getElementById("canvasTooltip"),
    btnToggleLayout: document.getElementById("btnToggleLayout"),
    layoutLabel: document.getElementById("layoutLabel"),
    btnZoomIn: document.getElementById("btnZoomIn"),
    btnZoomOut: document.getElementById("btnZoomOut"),
    btnResetView: document.getElementById("btnResetView"),
    btnExportPng: document.getElementById("btnExportPng"),

    hostDrawer: document.getElementById("hostDrawer"),
    drawerTitle: document.getElementById("drawerTitle"),
    drawerSubtitle: document.getElementById("drawerSubtitle"),
    drawerBody: document.getElementById("drawerBody"),
    btnCloseDrawer: document.getElementById("btnCloseDrawer"),

    visibleHostsCount: document.getElementById("visibleHostsCount"),
    hostListContainer: document.getElementById("hostListContainer"),
    vulnsSummaryContainer: document.getElementById("vulnsSummaryContainer"),
    btnExpandAll: document.getElementById("btnExpandAll"),
    btnCollapseAll: document.getElementById("btnCollapseAll"),
    btnExportJSON: document.getElementById("btnExportJSON"),
    btnExportCSV: document.getElementById("btnExportCSV"),

    matrixContainer: document.getElementById("matrixContainer"),
    chartsGridContainer: document.getElementById("chartsGridContainer"),

    diffBaseFileInput: document.getElementById("diffBaseFileInput"),
    diffTargetFileInput: document.getElementById("diffTargetFileInput"),
    btnSelectDiffBase: document.getElementById("btnSelectDiffBase"),
    btnSelectDiffTarget: document.getElementById("btnSelectDiffTarget"),
    diffBaseName: document.getElementById("diffBaseName"),
    diffTargetName: document.getElementById("diffTargetName"),
    btnRunDiff: document.getElementById("btnRunDiff"),
    diffResultContainer: document.getElementById("diffResultContainer"),

    toast: document.getElementById("toast")
  };

  /* ======================================================================
     3B. DICIONÁRIO DE IDIOMAS (PORTUGUÊS / INGLÊS) E PERSISTÊNCIA LOCAL
     ====================================================================== */
  const LANG_STORAGE_KEY = "nmap_mapper_lang";

  /**
   * Recupera o idioma salvo no localStorage (ou retorna "pt" como padrão).
   */
  function getSavedLang() {
    try {
      const saved = localStorage.getItem(LANG_STORAGE_KEY);
      if (saved === "en" || saved === "pt") {
        return saved;
      }
    } catch (_) {
      // Ignora restrições de acesso ao localStorage
    }
    return "pt";
  }

  /**
   * Persiste o idioma selecionado no localStorage.
   */
  function saveLang(lang) {
    try {
      if (lang === "en" || lang === "pt") {
        localStorage.setItem(LANG_STORAGE_KEY, lang);
      }
    } catch (_) {
      // Ignora restrições de acesso ao localStorage
    }
  }

  const I18N = {
    pt: {
      docTitle: "Nmap Visual Mapper — Análise Local de XML",
      localBadge: "100% Local / Offline",
      metaDefault: "Processamento client-side via FileReader & DOMParser — nenhum dado sai do seu navegador",
      openXml: "Abrir XML do Nmap",
      loadSample: "Carregar Exemplo XML",
      dropTitleDefault: 'Arraste e solte seu arquivo <code>scan.xml</code> aqui ou clique para selecionar',
      dropSubtitleDefault: 'Compatível com saídas geradas por <code>nmap -oX arquivo.xml</code> ou <code>nmap -oA prefixo</code> (inclui suporte automático a <code>--traceroute</code>, detecção de SO e versões de serviços).',
      dropTitleActive: 'Arquivo ativo: <code>{file}</code>',
      dropSubtitleActive: "Arraste outro arquivo XML a qualquer momento para substituir a visualização atual.",
      kpiOnline: "Hosts Online (Up)",
      offlineHidden: "{count} offline ocultado(s)",
      kpiOpenPorts: "Portas Abertas",
      kpiVulns: "Alertas / CVEs",
      vulnHosts: "{count} host(s) afetado(s)",
      kpiServices: "Serviços Únicos",
      tabTopology: "Mapa de Topologia",
      tabHosts: "Hosts Online & Detalhes",
      tabVulns: "Vulnerabilidades & Riscos",
      tabMatrix: "Matriz Host × Porta",
      tabCharts: "Gráficos (SO & Serviços)",
      tabDiff: "Comparar Scans (Diff)",
      terminalBtn: "Terminal",
      searchPlaceholder: "Filtrar IP, PTR, SO, porta, CVE ou serviço...",
      devFilterAll: "Todos os dispositivos",
      sevFilterAll: "Todas as severidades",
      vulnFilterBtn: "⚠ Somente Vulneráveis",
      portAll: "Todas as portas",
      portOpen: "Apenas Abertas (open)",
      portFiltered: "Apenas Filtradas (filtered)",
      portOpenFiltered: "Abertas ou Filtradas",
      layoutPrefix: "Layout:",
      layoutForce: "Força Física",
      layoutRadial: "Radial Hierárquico",
      zoomInTitle: "Aumentar Zoom",
      zoomOutTitle: "Diminuir Zoom",
      centerBtn: "Centralizar",
      exportPngBtn: "Exportar PNG",
      pngExported: "Imagem PNG da topologia exportada!",
      chartServicesTitle: "Top Serviços & Portas Abertas",
      chartOsTitle: "Distribuição de Sistemas Operacionais (SO)",
      chartNoData: "Sem dados suficientes para gerar o gráfico.",
      diffSelectBaseBtn: "Selecionar Baseline XML",
      diffSelectTargetBtn: "Selecionar Scan Atual XML",
      diffRunBtn: "Executar Comparação",
      diffClearBtn: "Limpar",
      diffBaselineLabel: "Baseline (Scan Anterior)",
      diffTargetLabel: "Target (Scan Atual)",
      diffUseActiveHint: "Usa scan ativo se vazio",
      diffNoFileHint: "Nenhum arquivo",
      diffNeedBaseline: "Selecione ao menos o XML de Baseline para comparar.",
      diffAddedHosts: "Hosts Novos (Online)",
      diffRemovedHosts: "Hosts Removidos / Offline",
      diffPortChanges: "Mudanças em Portas",
      diffNewVulns: "Novas Vulnerabilidades",
      diffNoneItem: "Nenhuma alteração nesta categoria.",
      diffPortOpened: "ABERTA",
      diffPortClosed: "FECHADA / AUSENTE",
      diffErrorPrefix: "Erro",
      matrixHostHeader: "Host Online / PTR",
      legendScanner: "Scanner (Origem)",
      legendHop: "Roteador / Hop / Sub-rede",
      legendOnline: "Host Online",
      legendCritical: "Host com CVE / Risco Crítico-Alto",
      legendMedium: "Alerta Médio / Filtrado",
      legendNote: "• Somente hosts online (up) exibidos • Clique no nó para detalhes",
      drawerNodeDetails: "Detalhes do nó",
      closeDrawerTitle: "Fechar painel",
      hostsHeaderPrefix: "Exibindo",
      hostsHeaderSuffix: "host(s) online. Clique em um host para ver PTR, OS, scripts NSE, CVEs e portas.",
      expandAll: "Expandir Todos",
      collapseAll: "Recolher Todos",
      exportJson: "Exportar JSON",
      exportCsv: "Exportar CSV",
      vulnsHeader: "Resumo consolidado de <strong>CVEs (NSE)</strong> e <strong>alertas de exposição de serviços</strong> encontrados nos hosts online.",
      footer: 'Nmap Visual Mapper — Ferramenta client-side para análise visual de XML do Nmap. Use apenas em redes e sistemas autorizados. · <a href="legal.html" style="color: var(--accent-cyan);">Termos de Uso &amp; Privacidade</a>',
      langSwitched: "Idioma alterado para Português (PT-BR).",
      noHostsFilter: "Nenhum host online corresponde aos filtros atuais.",
      noVulnsFilter: "Nenhuma vulnerabilidade, CVE ou alerta de exposição encontrado nos hosts filtrados.",
      noMatrixData: "Nenhum dado disponível para exibir na matriz.",
      sevCritical: "Crítico",
      sevHigh: "Alto",
      sevMedium: "Médio",
      sevInfo: "Info",
      srcHeuristic: "Heurística de Risco",
      srcVersionSig: "Assinatura de Versão",
      vulnNseDesc: "Identificado pelo script {script}{portPart}.",
      vulnOnPort: " na porta {port}",
      vulnNseDetected: "Falha detectada via {script}",
      vulnTelnetTitle: "Serviço Telnet (texto claro) exposto",
      vulnTelnetDesc: "Tráfego e credenciais trafegam sem criptografia; risco elevado de interceptação.",
      vulnFtpTitle: "FTP sem criptografia exposto",
      vulnFtpDesc: "Protocolo de transferência sem TLS; credenciais podem ser capturadas na rede.",
      vulnSmbTitle: "Compartilhamento SMB ({port}) exposto",
      vulnSmbDesc: "Alvo frequente para movimentação lateral, enumeração nula e exploits SMB.",
      vulnRdpTitle: "Área de Trabalho Remota (RDP {port}) exposta",
      vulnRdpDesc: "Superfície crítica para força bruta e vulnerabilidades remotas de desktop.",
      vulnVncTitle: "Acesso remoto VNC ({port}) exposto",
      vulnVncDesc: "VNC frequentemente utiliza autenticação fraca ou sem criptografia nativa.",
      vulnDbTitle: "Banco de Dados / Cache ({service} • {port}) acessível na rede",
      vulnDbDesc: "Serviços de dados devem ficar restritos à rede interna de aplicação (especialmente Redis/MongoDB sem auth).",
      vulnHttpTitle: "Servidor Web HTTP ({port}) sem HTTPS",
      vulnHttpDesc: "Aplicação web servida apenas em texto claro sem canal criptografado correspondente.",
      vulnApacheTitle: "Apache HTTP Server 2.4.49/2.4.50 (Path Traversal / RCE)",
      vulnApacheDesc: "Versão sabidamente vulnerável a Path Traversal e Execução Remota de Código.",
      vulnVsftpdTitle: "vsftpd 2.3.4 Backdoor Command Execution",
      vulnVsftpdDesc: "Versão comprometida contendo backdoor na porta 6200.",
      vulnAdbTitle: "Android Debug Bridge (ADB {port}) exposto",
      vulnAdbDesc: "Porta ADB aberta na rede pode permitir acesso remoto não autenticado ao dispositivo/shell.",
      hostVulnsSectionTitle: "Vulnerabilidades & Riscos Detectados ({count})",
      drawerVulnsSectionTitle: "Vulnerabilidades & Riscos ({count})",
      noVulnsDetectedBadge: "✓ Nenhuma falha ou risco crítico detectado",
      noOpenPortsBadge: "Sem portas abertas",
      alertsBadge: "⚠ {count} alerta(s) • {severity}",
      noPortsForFilter: "Nenhuma porta registrada para este filtro.",
      colPort: "Porta",
      colState: "Estado",
      colService: "Serviço",
      colProductScript: "Produto / Versão / Scripts",
      colReason: "Motivo",
      colServiceVersionNse: "Serviço / Versão / NSE",
      hostScriptsTitle: "Host Scripts (NSE)",
      hostScriptsCountTitle: "Host Scripts NSE ({count})",
      subnetLabel: "Sub-rede:",
      macLabel: "MAC:",
      vendorUnknown: "Vendor desconhecido",
      uptimeLabel: "Uptime:",
      distanceLabel: "Distância:",
      hopsUnit: "hop(s)",
      hopsUnitDrawer: "salto(s)",
      noMatrixPorts: "Nenhuma porta encontrada nos hosts filtrados.",
      noExportData: "Não há dados filtrados para exportar.",
      exportSuccess: "Arquivo {ext} exportado com sucesso!",
      fileReadError: "Falha ao ler o arquivo local.",
      xmlLoadedToast: "XML carregado: {online} host(s) online exibido(s){offlinePart}.",
      xmlOfflinePart: " ({count} offline ocultado(s))",
      sampleLoadError: "Erro ao carregar exemplo: {msg}",
      drawerScannerTitle: "Scanner (Origem)",
      drawerScannerSub: "Ponto de partida da varredura Nmap",
      drawerExecInfo: "Informações da Execução",
      drawerStartLabel: "Início:",
      drawerOnlineLabel: "Hosts Online:",
      drawerOnlineVal: "{online} ativo(s) ({offline} offline ocultado(s))",
      drawerTraceValYes: "Sim (Topologia por Hops)",
      drawerTraceValNo: "Não (Agrupado por Sub-rede)",
      drawerArgsLabel: "Argumentos:",
      drawerSubnetSub: "Agrupamento lógico de sub-rede (/24)",
      drawerSubnetSummary: "Resumo da Sub-rede",
      drawerSubnetHosts: "Hosts online:",
      drawerSubnetTip: "Dica: Execute o Nmap com <code>--traceroute</code> para visualizar o caminho real de roteadores e saltos intermediários.",
      drawerHopRouter: "Roteador / Hop Intermediário",
      drawerHopTitle: "Salto Intermediário (Traceroute Hop)",
      drawerHopNotResolved: "Não resolvido",
      drawerHopTtlLabel: "TTL / Salto:",
      drawerHopNote: "Este equipamento apareceu na rota do <code>--traceroute</code>, mas não estava na lista direta de alvos escaneados.",
      drawerHostnamesUnresolved: "Não resolvido",
      drawerIdSection: "Identificação & Detalhes da Máquina",
      drawerDeviceTypeLabel: "Tipo de Dispositivo:",
      drawerPtrLabel: "Registro PTR:",
      drawerNoPtr: "Sem PTR",
      drawerHostnamesLabel: "Hostnames:",
      drawerStatusLabel: "Status:",
      drawerOnlineStatus: "ONLINE ({status} • {reason})",
      drawerOsLabel: "Sistema (SO):",
      drawerMacLabel: "MAC / Vendor:",
      drawerNoMac: "Não disponível (L3)",
      drawerTcpSeqLabel: "Seq. TCP:",
      drawerPortLabel: "Porta:",
      drawerSourceLabel: "Origem:",
      drawerBootLabel: "Boot:",
      drawerRouteSection: "Rota / Traceroute",
      drawerOriginPill: "Origem",
      drawerNoTrace: "Sem dados de traceroute (agrupado via {subnet}).",
      drawerPortsSection: "Portas & Serviços ({count})",
      drawerNoPorts: "Nenhuma porta registrada.",
      graphScannerLabel: "Scanner (Origem)",
      graphOpenPortsTooltip: "{count} porta(s) aberta(s) • Clique para detalhes",
      graphInspectTooltip: "Clique para inspecionar",
      graphAlertsTooltip: "⚠ {count} alerta(s) ({severity})",
      devScanner: "Scanner",
      devRouter: "Roteador",
      devSwitch: "Switch",
      devFirewall: "Firewall",
      devServer: "Servidor",
      devMobile: "Celular / Mobile",
      devWorkstation: "Desktop / Workstation",
      devIot: "IoT / Dispositivo",
      devSubnet: "Sub-rede"
    },
    en: {
      docTitle: "Nmap Visual Mapper — Local XML Analyzer",
      localBadge: "100% Local / Offline",
      metaDefault: "Client-side processing via FileReader & DOMParser — no data leaves your browser",
      openXml: "Open Nmap XML",
      loadSample: "Load Sample XML",
      dropTitleDefault: 'Drag and drop your <code>scan.xml</code> file here or click to select',
      dropSubtitleDefault: 'Compatible with outputs generated by <code>nmap -oX file.xml</code> or <code>nmap -oA prefix</code> (includes automatic <code>--traceroute</code>, OS detection, and service version support).',
      dropTitleActive: 'Active file: <code>{file}</code>',
      dropSubtitleActive: "Drag another XML file at any time to replace the current view.",
      kpiOnline: "Online Hosts (Up)",
      offlineHidden: "{count} offline hidden",
      kpiOpenPorts: "Open Ports",
      kpiVulns: "Alerts / CVEs",
      vulnHosts: "{count} host(s) affected",
      kpiServices: "Unique Services",
      tabTopology: "Topology Graph",
      tabHosts: "Online Hosts & Details",
      tabVulns: "Vulnerabilities & Risks",
      tabMatrix: "Host × Port Matrix",
      tabCharts: "Charts (OS & Services)",
      tabDiff: "Compare Scans (Diff)",
      terminalBtn: "Terminal",
      searchPlaceholder: "Filter IP, PTR, OS, port, CVE, or service...",
      devFilterAll: "All devices",
      sevFilterAll: "All severities",
      vulnFilterBtn: "⚠ Vulnerable Only",
      portAll: "All ports",
      portOpen: "Open Only (open)",
      portFiltered: "Filtered Only (filtered)",
      portOpenFiltered: "Open or Filtered",
      layoutPrefix: "Layout:",
      layoutForce: "Force-Directed",
      layoutRadial: "Radial Hierarchy",
      zoomInTitle: "Zoom In",
      zoomOutTitle: "Zoom Out",
      centerBtn: "Center",
      exportPngBtn: "Export PNG",
      pngExported: "Topology PNG image exported!",
      chartServicesTitle: "Top Services & Open Ports",
      chartOsTitle: "Operating System (OS) Distribution",
      chartNoData: "Not enough data to render this chart.",
      diffSelectBaseBtn: "Select Baseline XML",
      diffSelectTargetBtn: "Select Current Scan XML",
      diffRunBtn: "Run Comparison",
      diffClearBtn: "Clear",
      diffBaselineLabel: "Baseline (Previous Scan)",
      diffTargetLabel: "Target (Current Scan)",
      diffUseActiveHint: "Uses active scan if empty",
      diffNoFileHint: "No file",
      diffNeedBaseline: "Please select at least the Baseline XML to compare.",
      diffAddedHosts: "New Online Hosts",
      diffRemovedHosts: "Removed / Offline Hosts",
      diffPortChanges: "Port Changes",
      diffNewVulns: "New Vulnerabilities",
      diffNoneItem: "No changes in this category.",
      diffPortOpened: "OPENED",
      diffPortClosed: "CLOSED / MISSING",
      diffErrorPrefix: "Error",
      matrixHostHeader: "Online Host / PTR",
      legendScanner: "Scanner (Source)",
      legendHop: "Router / Hop / Subnet",
      legendOnline: "Online Host",
      legendCritical: "Host with CVE / Critical-High Risk",
      legendMedium: "Medium Alert / Filtered",
      legendNote: "• Online hosts (up) only • Click node for details",
      drawerNodeDetails: "Node details",
      closeDrawerTitle: "Close panel",
      hostsHeaderPrefix: "Showing",
      hostsHeaderSuffix: "online host(s). Click a host to view PTR, OS, NSE scripts, CVEs, and ports.",
      expandAll: "Expand All",
      collapseAll: "Collapse All",
      exportJson: "Export JSON",
      exportCsv: "Export CSV",
      vulnsHeader: "Consolidated summary of <strong>CVEs (NSE)</strong> and <strong>service exposure alerts</strong> found across online hosts.",
      footer: 'Nmap Visual Mapper — Client-side visual analyzer for Nmap XML. Use only on authorized networks and systems. · <a href="legal.html" style="color: var(--accent-cyan);">Terms of Use &amp; Privacy</a>',
      langSwitched: "Language switched to English (EN).",
      noHostsFilter: "No online hosts match the current filters.",
      noVulnsFilter: "No vulnerabilities, CVEs, or exposure alerts found in filtered hosts.",
      noMatrixData: "No data available to display in the matrix.",
      sevCritical: "Critical",
      sevHigh: "High",
      sevMedium: "Medium",
      sevInfo: "Info",
      srcHeuristic: "Risk Heuristic",
      srcVersionSig: "Version Signature",
      vulnNseDesc: "Identified by script {script}{portPart}.",
      vulnOnPort: " on port {port}",
      vulnNseDetected: "Issue detected via {script}",
      vulnTelnetTitle: "Cleartext Telnet service exposed",
      vulnTelnetDesc: "Traffic and credentials travel unencrypted; high risk of eavesdropping.",
      vulnFtpTitle: "Unencrypted FTP service exposed",
      vulnFtpDesc: "Transfer protocol without TLS; credentials may be intercepted on the network.",
      vulnSmbTitle: "SMB share ({port}) exposed",
      vulnSmbDesc: "Frequent target for lateral movement, null enumeration, and SMB exploits.",
      vulnRdpTitle: "Remote Desktop (RDP {port}) exposed",
      vulnRdpDesc: "Critical attack surface for brute force and remote desktop vulnerabilities.",
      vulnVncTitle: "VNC remote access ({port}) exposed",
      vulnVncDesc: "VNC often uses weak authentication or lacks native encryption.",
      vulnDbTitle: "Database / Cache ({service} • {port}) reachable on network",
      vulnDbDesc: "Data services should stay restricted to internal app networks (especially unauthenticated Redis/MongoDB).",
      vulnHttpTitle: "HTTP Web Server ({port}) without HTTPS",
      vulnHttpDesc: "Web application served in cleartext without a corresponding encrypted channel.",
      vulnApacheTitle: "Apache HTTP Server 2.4.49/2.4.50 (Path Traversal / RCE)",
      vulnApacheDesc: "Known vulnerable version to Path Traversal and Remote Code Execution.",
      vulnVsftpdTitle: "vsftpd 2.3.4 Backdoor Command Execution",
      vulnVsftpdDesc: "Compromised version containing a backdoor on port 6200.",
      vulnAdbTitle: "Android Debug Bridge (ADB {port}) exposed",
      vulnAdbDesc: "Open ADB port on the network can allow unauthenticated remote shell/device access.",
      hostVulnsSectionTitle: "Detected Vulnerabilities & Risks ({count})",
      drawerVulnsSectionTitle: "Vulnerabilities & Risks ({count})",
      noVulnsDetectedBadge: "✓ No vulnerabilities or critical risks detected",
      noOpenPortsBadge: "No open ports",
      alertsBadge: "⚠ {count} alert(s) • {severity}",
      noPortsForFilter: "No ports recorded for this filter.",
      colPort: "Port",
      colState: "State",
      colService: "Service",
      colProductScript: "Product / Version / Scripts",
      colReason: "Reason",
      colServiceVersionNse: "Service / Version / NSE",
      hostScriptsTitle: "Host Scripts (NSE)",
      hostScriptsCountTitle: "NSE Host Scripts ({count})",
      subnetLabel: "Subnet:",
      macLabel: "MAC:",
      vendorUnknown: "Unknown vendor",
      uptimeLabel: "Uptime:",
      distanceLabel: "Distance:",
      hopsUnit: "hop(s)",
      hopsUnitDrawer: "hop(s)",
      noMatrixPorts: "No ports found in filtered hosts.",
      noExportData: "No filtered data available to export.",
      exportSuccess: "{ext} file exported successfully!",
      fileReadError: "Failed to read local file.",
      xmlLoadedToast: "XML loaded: {online} online host(s) shown{offlinePart}.",
      xmlOfflinePart: " ({count} offline hidden)",
      sampleLoadError: "Error loading sample: {msg}",
      drawerScannerTitle: "Scanner (Source)",
      drawerScannerSub: "Nmap scan starting point",
      drawerExecInfo: "Execution Details",
      drawerStartLabel: "Start:",
      drawerOnlineLabel: "Online Hosts:",
      drawerOnlineVal: "{online} active ({offline} offline hidden)",
      drawerTraceValYes: "Yes (Hop Topology)",
      drawerTraceValNo: "No (Grouped by Subnet)",
      drawerArgsLabel: "Arguments:",
      drawerSubnetSub: "Logical /24 subnet grouping",
      drawerSubnetSummary: "Subnet Summary",
      drawerSubnetHosts: "Online hosts:",
      drawerSubnetTip: "Tip: Run Nmap with <code>--traceroute</code> to view the actual path of routers and intermediate hops.",
      drawerHopRouter: "Router / Intermediate Hop",
      drawerHopTitle: "Intermediate Hop (Traceroute)",
      drawerHopNotResolved: "Unresolved",
      drawerHopTtlLabel: "TTL / Hop:",
      drawerHopNote: "This device appeared in the <code>--traceroute</code> path, but was not in the direct scan target list.",
      drawerHostnamesUnresolved: "Unresolved",
      drawerIdSection: "Identification & Machine Details",
      drawerDeviceTypeLabel: "Device Type:",
      drawerPtrLabel: "PTR Record:",
      drawerNoPtr: "No PTR",
      drawerHostnamesLabel: "Hostnames:",
      drawerStatusLabel: "Status:",
      drawerOnlineStatus: "ONLINE ({status} • {reason})",
      drawerOsLabel: "OS:",
      drawerMacLabel: "MAC / Vendor:",
      drawerNoMac: "Unavailable (L3)",
      drawerTcpSeqLabel: "TCP Seq.:",
      drawerPortLabel: "Port:",
      drawerSourceLabel: "Source:",
      drawerBootLabel: "Boot:",
      drawerRouteSection: "Route / Traceroute",
      drawerOriginPill: "Origin",
      drawerNoTrace: "No traceroute data (grouped via {subnet}).",
      drawerPortsSection: "Ports & Services ({count})",
      drawerNoPorts: "No ports recorded.",
      graphScannerLabel: "Scanner (Source)",
      graphOpenPortsTooltip: "{count} open port(s) • Click for details",
      graphInspectTooltip: "Click to inspect",
      graphAlertsTooltip: "⚠ {count} alert(s) ({severity})",
      devScanner: "Scanner",
      devRouter: "Router",
      devSwitch: "Switch",
      devFirewall: "Firewall",
      devServer: "Server",
      devMobile: "Mobile / Phone",
      devWorkstation: "Desktop / Workstation",
      devIot: "IoT / Device",
      devSubnet: "Subnet"
    }
  };

  let currentLang = getSavedLang();

  function t(key, vars = {}) {
    const dict = I18N[currentLang] || I18N.pt;
    let str = dict[key] || I18N.pt[key] || key;
    Object.keys(vars).forEach(k => {
      const val = vars[k] === undefined || vars[k] === null ? "" : String(vars[k]);
      str = str.split(`{${k}}`).join(val);
    });
    return str;
  }

  function applyLanguage(lang) {
    currentLang = lang === "en" ? "en" : "pt";
    saveLang(currentLang);
    document.documentElement.lang = currentLang === "en" ? "en" : "pt-BR";
    document.title = t("docTitle");
    if (dom.langBadge) {
      dom.langBadge.textContent = currentLang === "en" ? "EN / PT" : "PT / EN";
    }
    if (dom.btnToggleLang) {
      dom.btnToggleLang.title = currentLang === "en"
        ? "Switch language / Alternar idioma (PT / EN)"
        : "Alternar idioma / Switch language (PT / EN)";
    }

    const brandBadgeEl = document.querySelector(".brand-badge");
    if (brandBadgeEl) {
      brandBadgeEl.textContent = t("localBadge");
    }

    if (!state.scanInfo.fileName) {
      if (dom.scanMetaInfo) dom.scanMetaInfo.textContent = t("metaDefault");
      if (dom.dropzoneTitle) dom.dropzoneTitle.innerHTML = t("dropTitleDefault");
      if (dom.dropzoneSubtitle) dom.dropzoneSubtitle.innerHTML = t("dropSubtitleDefault");
    } else {
      updateHeaderAndDropzone();
    }

    if (dom.btnSelectFile) {
      const textNode = Array.from(dom.btnSelectFile.childNodes).find(
        n => n.nodeType === Node.TEXT_NODE && n.textContent.trim().length > 0
      );
      if (textNode) {
        textNode.textContent = ` ${t("openXml")}`;
      } else {
        dom.btnSelectFile.append(` ${t("openXml")}`);
      }
      dom.btnSelectFile.title = t("openXml");
    }

    if (dom.btnLoadSample) {
      const sampleLabel = dom.btnLoadSample.querySelector('[data-i18n="loadSample"]');
      if (sampleLabel) {
        sampleLabel.textContent = t("loadSample");
      } else {
        dom.btnLoadSample.textContent = t("loadSample");
      }
      dom.btnLoadSample.title = t("loadSample");
    }

    const openTerminalLabel = document.getElementById("openTerminalLabel");
    if (openTerminalLabel) openTerminalLabel.textContent = t("terminalBtn");

    const statSpans = document.querySelectorAll(".stats-grid .stat-info span");
    if (statSpans[0]) statSpans[0].textContent = t("kpiOnline");
    if (statSpans[1]) statSpans[1].textContent = t("kpiOpenPorts");
    if (statSpans[2]) statSpans[2].textContent = t("kpiVulns");
    if (statSpans[3]) statSpans[3].textContent = t("kpiServices");

    const vulnHostsSet = new Set(
      state.hosts.filter(h => Array.isArray(h.vulnerabilities) && h.vulnerabilities.length > 0).map(h => h.ip)
    );
    if (dom.statOfflineHidden) {
      dom.statOfflineHidden.textContent = t("offlineHidden", { count: state.offlineHostsCount });
    }
    if (dom.statVulnHostsCount) {
      dom.statVulnHostsCount.textContent = t("vulnHosts", { count: vulnHostsSet.size });
    }

    const tabMap = {
      "tab-topology": "tabTopology",
      "tab-hosts": "tabHosts",
      "tab-vulns": "tabVulns",
      "tab-matrix": "tabMatrix",
      "tab-charts": "tabCharts",
      "tab-diff": "tabDiff"
    };
    dom.tabBtns.forEach(btn => {
      const id = btn.getAttribute("data-tab");
      const svg = btn.querySelector("svg");
      if (tabMap[id] && svg) {
        btn.innerHTML = `${svg.outerHTML} ${t(tabMap[id])}`;
      }
    });

    if (dom.searchInput) dom.searchInput.placeholder = t("searchPlaceholder");

    if (dom.deviceTypeFilter) {
      const devOpts = dom.deviceTypeFilter.options;
      const devKeys = ["devFilterAll", "devServer", "devRouter", "devSwitch", "devFirewall", "devMobile", "devWorkstation", "devIot"];
      devKeys.forEach((k, idx) => {
        if (devOpts[idx]) devOpts[idx].textContent = t(k);
      });
    }

    if (dom.severityFilter) {
      const sevOpts = dom.severityFilter.options;
      const sevKeys = ["sevFilterAll", "sevCritical", "sevHigh", "sevMedium", "sevInfo"];
      sevKeys.forEach((k, idx) => {
        if (sevOpts[idx]) sevOpts[idx].textContent = t(k);
      });
    }

    if (dom.btnFilterVulnOnly) dom.btnFilterVulnOnly.textContent = t("vulnFilterBtn");

    if (dom.portStateFilter) {
      const opts = dom.portStateFilter.options;
      if (opts[0]) opts[0].textContent = t("portAll");
      if (opts[1]) opts[1].textContent = t("portOpen");
      if (opts[2]) opts[2].textContent = t("portFiltered");
      if (opts[3]) opts[3].textContent = t("portOpenFiltered");
    }

    if (dom.btnToggleLayout) {
      dom.btnToggleLayout.innerHTML = `${t("layoutPrefix")} <strong id="layoutLabel" class="layout-label-accent">${graphEngine.layoutMode === "force" ? t("layoutForce") : t("layoutRadial")}</strong>`;
      dom.layoutLabel = document.getElementById("layoutLabel");
    }
    if (dom.btnZoomIn) dom.btnZoomIn.title = t("zoomInTitle");
    if (dom.btnZoomOut) dom.btnZoomOut.title = t("zoomOutTitle");
    if (dom.btnResetView) dom.btnResetView.textContent = t("centerBtn");
    if (dom.btnExportPng) dom.btnExportPng.textContent = t("exportPngBtn");

    if (dom.btnSelectDiffBase) dom.btnSelectDiffBase.textContent = t("diffSelectBaseBtn");
    if (dom.btnSelectDiffTarget) dom.btnSelectDiffTarget.textContent = t("diffSelectTargetBtn");
    if (dom.btnRunDiff) dom.btnRunDiff.textContent = t("diffRunBtn");
    if (dom.btnClearFilters) dom.btnClearFilters.textContent = t("diffClearBtn");

    const diffLabels = document.querySelectorAll("#tab-diff .diff-label");
    if (diffLabels[0]) diffLabels[0].textContent = t("diffBaselineLabel");
    if (diffLabels[1]) diffLabels[1].textContent = t("diffTargetLabel");

    if (!state.diffBaselineName && dom.diffBaseName) dom.diffBaseName.textContent = t("diffNoFileHint");
    if (!state.diffTargetName && dom.diffTargetName) dom.diffTargetName.textContent = t("diffUseActiveHint");

    const legendItems = document.querySelectorAll(".canvas-legend .legend-item");
    if (legendItems[0]) legendItems[0].innerHTML = `<span class="legend-dot legend-dot--scanner"></span> ${t("legendScanner")}`;
    if (legendItems[1]) legendItems[1].innerHTML = `<span class="legend-dot legend-dot--hop"></span> ${t("legendHop")}`;
    if (legendItems[2]) legendItems[2].innerHTML = `<span class="legend-dot legend-dot--online"></span> ${t("legendOnline")}`;
    if (legendItems[3]) legendItems[3].innerHTML = `<span class="legend-dot legend-dot--critical"></span> ${t("legendCritical")}`;
    if (legendItems[4]) legendItems[4].innerHTML = `<span class="legend-dot legend-dot--medium"></span> ${t("legendMedium")}`;
    if (legendItems[5]) legendItems[5].textContent = t("legendNote");

    if (dom.btnCloseDrawer) dom.btnCloseDrawer.title = t("closeDrawerTitle");

    const hostsHeaderBar = document.querySelector("#tab-hosts .table-header-bar > div");
    if (hostsHeaderBar) {
      hostsHeaderBar.innerHTML = `${t("hostsHeaderPrefix")} <strong id="visibleHostsCount" class="summary-strong">${state.filteredHosts.length}</strong> ${t("hostsHeaderSuffix")}`;
      dom.visibleHostsCount = document.getElementById("visibleHostsCount");
    }
    if (dom.btnExpandAll) dom.btnExpandAll.textContent = t("expandAll");
    if (dom.btnCollapseAll) dom.btnCollapseAll.textContent = t("collapseAll");
    if (dom.btnExportJSON) dom.btnExportJSON.textContent = t("exportJson");
    if (dom.btnExportCSV) dom.btnExportCSV.textContent = t("exportCsv");

    const vulnsHeaderBar = document.querySelector("#tab-vulns .table-header-bar > div");
    if (vulnsHeaderBar) {
      vulnsHeaderBar.innerHTML = t("vulnsHeader");
    }

    const footerEl = document.querySelector("footer");
    if (footerEl) {
      footerEl.innerHTML = t("footer");
    }

    if (state.hosts.length > 0) {
      reanalyzeAllHostsVulnerabilities();
      applyFiltersAndRender();
      if (state.selectedNodeId) {
        const currentNode = graphEngine.nodes.find(n => n.id === state.selectedNodeId);
        if (currentNode) openHostDrawer(currentNode);
      }
    } else if (graphEngine) {
      graphEngine.rebuildFromHosts([], state.scanInfo.hasTraceroute);
      graphEngine.render();
    }
  }

  function reanalyzeAllHostsVulnerabilities() {
    state.hosts.forEach(host => {
      host.vulnerabilities = analyzeHostVulnerabilities(host);
    });
  }

  /* ======================================================================
     4. UTILITÁRIOS (ESCAPING, FORMATAÇÃO, BADGES E SEVERIDADE)
     ====================================================================== */
  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function formatUptime(secondsStr) {
    const sec = Number(secondsStr);
    if (!sec || isNaN(sec)) return "";
    const days = Math.floor(sec / 86400);
    const hours = Math.floor((sec % 86400) / 3600);
    const mins = Math.floor((sec % 3600) / 60);
    const parts = [];
    if (days > 0) parts.push(`${days}d`);
    if (hours > 0) parts.push(`${hours}h`);
    if (mins > 0) parts.push(`${mins}m`);
    return parts.join(" ") || `${sec}s`;
  }

  function getSeverityRank(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "crítico" || s === "critical") return 4;
    if (s === "alto" || s === "high") return 3;
    if (s === "médio" || s === "medium") return 2;
    return 1;
  }

  function getSeverityBadgeClass(sev) {
    const rank = getSeverityRank(sev);
    if (rank === 4) return "sev-critical";
    if (rank === 3) return "sev-high";
    if (rank === 2) return "sev-medium";
    return "sev-info";
  }

  function getSeverityBorderClass(sev) {
    const rank = getSeverityRank(sev);
    if (rank === 4) return "sev-border-critical";
    if (rank === 3) return "sev-border-high";
    if (rank === 2) return "sev-border-medium";
    return "sev-border-info";
  }

  function cvssToSeverity(score) {
    const num = parseFloat(score);
    if (isNaN(num)) return t("sevHigh");
    if (num >= 9.0) return t("sevCritical");
    if (num >= 7.0) return t("sevHigh");
    if (num >= 4.0) return t("sevMedium");
    return t("sevInfo");
  }

  function showToast(message) {
    dom.toast.textContent = message;
    dom.toast.classList.add("show");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      dom.toast.classList.remove("show");
    }, 3400);
  }

  function getServiceCategoryClass(portId, serviceName) {
    const s = (serviceName || "").toLowerCase();
    const p = Number(portId);
    if ([80, 443, 8080, 8443, 8000, 9100].includes(p) || s.includes("http")) return "svc-web";
    if ([22, 23, 3389, 5900].includes(p) || s.includes("ssh") || s.includes("ms-wbt") || s.includes("telnet")) return "svc-remote";
    if ([135, 139, 445].includes(p) || s.includes("smb") || s.includes("microsoft-ds") || s.includes("netbios")) return "svc-smb";
    if ([1433, 1521, 3306, 5432, 6379, 27017].includes(p) || s.includes("sql") || s.includes("redis") || s.includes("mongo") || s.includes("oracle")) return "svc-db";
    if ([53, 88, 389, 636].includes(p) || s.includes("domain") || s.includes("ldap") || s.includes("kerberos")) return "svc-dns";
    return "svc-default";
  }

  function getPortStateBadgeClass(portState) {
    if (portState === "open") return "badge-open";
    if (portState && portState.includes("filtered")) return "badge-filtered";
    return "badge-closed";
  }

  function getSubnet24(ip) {
    if (!ip || !ip.includes(".")) return "Rede Desconhecida";
    const parts = ip.split(".");
    if (parts.length !== 4) return ip;
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }

  /* ======================================================================
     4B. DETECÇÃO DO TIPO DE DISPOSITIVO (CELULAR, ROTEADOR, SWITCH, SERVIDOR...)
     ====================================================================== */
  function detectDeviceType(host) {
    if (!host) return "iot";

    const osStr = `${host.os || ""} ${(host.osCpes || []).join(" ")}`.toLowerCase();
    const osClassTypes = (host.osClasses || []).map(c => (c.type || "").toLowerCase()).join(" ");
    const osClassFamilies = (host.osClasses || []).map(c => `${c.vendor || ""} ${c.osfamily || ""} ${c.osgen || ""}`.toLowerCase()).join(" ");
    const vendorStr = (host.vendor || "").toLowerCase();
    const nameStr = `${host.ptr || ""} ${host.hostname || ""}`.toLowerCase();
    const scriptsStr = [
      ...(host.hostScripts || []).map(s => `${s.id || ""} ${s.output || ""}`),
      ...(host.ports || []).flatMap(p => (p.scripts || []).map(s => `${s.id || ""} ${s.output || ""}`))
    ].join(" ").toLowerCase();
    const openPorts = new Set((host.ports || []).filter(p => p.state === "open").map(p => Number(p.portid)));
    const servicesStr = (host.ports || []).map(p => `${p.service || ""} ${p.product || ""}`.toLowerCase()).join(" ");
    const combinedMobileText = `${osStr} ${osClassFamilies} ${vendorStr} ${nameStr} ${scriptsStr}`;

    // Celular / Smartphone / Tablet (prioridade antes de regras genéricas de IoT/desktop)
    const mobileKeywords = [
      "android",
      "iphone",
      "ipad",
      "ipod",
      "ios ",
      "ios-",
      "harmonyos",
      "emui",
      "miui",
      "oneui",
      "coloros",
      "funtouch",
      "hyperos",
      "smartphone",
      "tablet",
      "mobile",
      "celular",
      "galaxy",
      "redmi",
      "poco",
      "realme",
      "moto ",
      "motorola",
      "oneplus",
      "nothing phone",
      "xperia",
      "zenfone",
      "pixel"
    ];

    const mobileVendors = [
      "samsung",
      "xiaomi",
      "motorola",
      "oneplus",
      "oppo",
      "vivo",
      "realme",
      "huawei",
      "honor",
      "tecno",
      "infinix",
      "nothing",
      "sony mobile",
      "google",
      "apple"
    ];

    const matchesMobileKeyword = mobileKeywords.some(kw => combinedMobileText.includes(kw));
    const matchesMobileVendor = mobileVendors.some(v => vendorStr.includes(v) || osClassFamilies.includes(v));
    const looksLikeServerOrInfra =
      osClassTypes.includes("firewall") ||
      osClassTypes.includes("router") ||
      osClassTypes.includes("switch") ||
      osStr.includes("windows server") ||
      osStr.includes("ubuntu") ||
      osStr.includes("debian") ||
      osStr.includes("red hat") ||
      osStr.includes("centos") ||
      nameStr.includes("srv") ||
      nameStr.includes("server") ||
      nameStr.includes("fw-") ||
      nameStr.includes("rtr-") ||
      nameStr.includes("sw-");

    // Se há indício claro de celular/tablet ou vendor mobile sem cara de servidor/roteador/switch
    if ((matchesMobileKeyword || matchesMobileVendor) && !looksLikeServerOrInfra) {
      // Se for Apple, evita confundir MacBook quando houver menção explícita a "mac os x" / "macos" sem indício mobile
      const isMacOsOnly = (osStr.includes("mac os x") || osStr.includes("macos")) && !matchesMobileKeyword && !nameStr.includes("iphone") && !nameStr.includes("ipad");
      if (!isMacOsOnly) {
        return "mobile";
      }
    }

    // Firewall / UTM
    if (
      osClassTypes.includes("firewall") ||
      osStr.includes("firewall") ||
      osStr.includes("pfsense") ||
      osStr.includes("fortigate") ||
      osStr.includes("sophos") ||
      osStr.includes("checkpoint") ||
      osStr.includes("openwrt") ||
      nameStr.includes("fw-") ||
      nameStr.includes("firewall") ||
      nameStr.includes("gateway")
    ) {
      return "firewall";
    }

    // Switch de Rede
    if (
      osClassTypes.includes("switch") ||
      osStr.includes("switch") ||
      osStr.includes("catalyst") ||
      osStr.includes("aruba") ||
      osStr.includes("juniper ex") ||
      nameStr.includes("sw-") ||
      nameStr.includes("switch") ||
      (vendorStr.includes("cisco") && nameStr.includes("sw"))
    ) {
      return "switch";
    }

    // Roteador
    if (
      osClassTypes.includes("router") ||
      osStr.includes("router") ||
      osStr.includes("cisco ios") ||
      osStr.includes("mikrotik") ||
      osStr.includes("routeros") ||
      osStr.includes("junos") ||
      osStr.includes("edgeos") ||
      nameStr.includes("rtr-") ||
      nameStr.includes("router") ||
      nameStr.includes("-rtr") ||
      host.isRouter
    ) {
      return "router";
    }

    // Servidor
    const hasServerPort =
      openPorts.has(80) ||
      openPorts.has(443) ||
      openPorts.has(8080) ||
      openPorts.has(8443) ||
      openPorts.has(3306) ||
      openPorts.has(5432) ||
      openPorts.has(1433) ||
      openPorts.has(1521) ||
      openPorts.has(6379) ||
      openPorts.has(27017) ||
      openPorts.has(445) ||
      openPorts.has(21) ||
      openPorts.has(25) ||
      openPorts.has(53);

    if (
      osStr.includes("server") ||
      osStr.includes("ubuntu") ||
      osStr.includes("debian") ||
      osStr.includes("red hat") ||
      osStr.includes("centos") ||
      osStr.includes("rocky") ||
      osStr.includes("alma") ||
      osStr.includes("nginx") ||
      osStr.includes("apache") ||
      nameStr.includes("srv") ||
      nameStr.includes("server") ||
      nameStr.includes("db-") ||
      nameStr.includes("app-") ||
      nameStr.includes("portal") ||
      nameStr.includes("filesrv") ||
      servicesStr.includes("postgresql") ||
      servicesStr.includes("mysql") ||
      servicesStr.includes("redis") ||
      servicesStr.includes("apache") ||
      servicesStr.includes("nginx") ||
      hasServerPort
    ) {
      return "server";
    }

    // Desktop / Workstation
    if (
      osStr.includes("windows 10") ||
      osStr.includes("windows 11") ||
      osStr.includes("windows 7") ||
      osStr.includes("windows 8") ||
      osStr.includes("mac os x") ||
      osStr.includes("macos") ||
      osClassTypes.includes("general purpose") ||
      openPorts.has(3389) ||
      openPorts.has(5900)
    ) {
      return "workstation";
    }

    return "iot";
  }

  function getDeviceTypeLabel(deviceType) {
    const map = {
      scanner: "devScanner",
      router: "devRouter",
      switch: "devSwitch",
      firewall: "devFirewall",
      server: "devServer",
      mobile: "devMobile",
      workstation: "devWorkstation",
      iot: "devIot",
      subnet: "devSubnet"
    };
    return t(map[deviceType] || "devIot");
  }

  function getDeviceIconEmoji(deviceType) {
    const icons = {
      scanner: "📡",
      router: "🔀",
      switch: "🖧",
      firewall: "🛡️",
      server: "🖥️",
      mobile: "📱",
      workstation: "💻",
      iot: "🔌",
      subnet: "🌐"
    };
    return icons[deviceType] || "🔌";
  }

  /* ======================================================================
     5. MOTOR DE DETECÇÃO DE VULNERABILIDADES (SCRIPTS NSE + HEURÍSTICA)
     ====================================================================== */
  function analyzeHostVulnerabilities(host) {
    const findings = [];
    const seenKeys = new Set();

    const addFinding = item => {
      const key = `${item.source}|${item.port || "host"}|${item.title}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
      findings.push(item);
    };

    const inspectScript = (script, portLabel) => {
      const id = (script.id || "").toLowerCase();
      const out = script.output || "";
      const outUpper = out.toUpperCase();

      const cveLineRegex = /(CVE-\d{4}-\d{4,7})(?:[\s\t]+(\d+\.\d+))?/gi;
      let match;
      let extractedCveCount = 0;
      while ((match = cveLineRegex.exec(out)) !== null) {
        const cveId = match[1].toUpperCase();
        const cvss = match[2] || "";
        const sev = cvss ? cvssToSeverity(cvss) : (outUpper.includes("CRITICAL") ? t("sevCritical") : t("sevHigh"));
        extractedCveCount++;
        addFinding({
          source: `NSE: ${script.id}`,
          port: portLabel,
          cve: cveId,
          cvss,
          severity: sev,
          title: `${cveId}${cvss ? ` (CVSS ${cvss})` : ""}`,
          description: t("vulnNseDesc", {
            script: script.id,
            portPart: portLabel ? t("vulnOnPort", { port: portLabel }) : ""
          }),
          evidence: out.trim()
        });
      }

      const isVulnScript =
        id.includes("vuln") ||
        id.includes("heartbleed") ||
        id.includes("poodle") ||
        id.includes("shellshock") ||
        id === "ftp-anon" ||
        outUpper.includes("VULNERABLE");

      if (isVulnScript && extractedCveCount === 0 && !outUpper.includes("NOT VULNERABLE")) {
        let sev = t("sevHigh");
        if (outUpper.includes("CRITICAL") || id.includes("ms17-010") || id.includes("heartbleed")) sev = t("sevCritical");
        else if (id === "ftp-anon") sev = t("sevHigh");
        else if (outUpper.includes("LIKELY VULNERABLE")) sev = t("sevMedium");

        addFinding({
          source: `NSE: ${script.id}`,
          port: portLabel,
          cve: "",
          cvss: "",
          severity: sev,
          title: t("vulnNseDetected", { script: script.id }),
          description: out.split("\n").map(l => l.trim()).filter(Boolean).slice(0, 2).join(" — "),
          evidence: out.trim()
        });
      }
    };

    host.hostScripts.forEach(s => inspectScript(s, ""));

    const openPortsSet = new Set(host.ports.filter(p => p.state === "open").map(p => p.portid));

    host.ports.forEach(p => {
      const portLabel = `${p.portid}/${p.protocol}`;
      p.scripts.forEach(s => inspectScript(s, portLabel));

      if (p.state !== "open") return;

      const svc = (p.service || "").toLowerCase();
      const prodVer = `${p.product} ${p.version}`.toLowerCase();

      if (p.portid === 5555 || svc === "adb" || prodVer.includes("android debug bridge")) {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: t("sevCritical"),
          title: t("vulnAdbTitle", { port: portLabel, portNum: p.portid }),
          description: t("vulnAdbDesc", { port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      }

      if (p.portid === 23 || svc === "telnet") {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: t("sevCritical"),
          title: t("vulnTelnetTitle", { port: portLabel, portNum: p.portid }),
          description: t("vulnTelnetDesc", { port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      } else if (p.portid === 21 || svc === "ftp") {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: t("sevHigh"),
          title: t("vulnFtpTitle", { port: portLabel, portNum: p.portid }),
          description: t("vulnFtpDesc", { port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      } else if (p.portid === 445 || svc === "microsoft-ds") {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: t("sevHigh"),
          title: t("vulnSmbTitle", { port: portLabel, portNum: p.portid }),
          description: t("vulnSmbDesc", { port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      } else if (p.portid === 3389 || svc === "ms-wbt-server") {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: t("sevHigh"),
          title: t("vulnRdpTitle", { port: portLabel, portNum: p.portid }),
          description: t("vulnRdpDesc", { port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      } else if ([5900, 5901].includes(p.portid) || svc.includes("vnc")) {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: t("sevHigh"),
          title: t("vulnVncTitle", { port: portLabel, portNum: p.portid }),
          description: t("vulnVncDesc", { port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      } else if ([3306, 5432, 1433, 1521, 6379, 27017].includes(p.portid) || ["mysql", "postgresql", "ms-sql-s", "redis", "mongod"].includes(svc)) {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: p.portid === 6379 || p.portid === 27017 ? t("sevCritical") : t("sevMedium"),
          title: t("vulnDbTitle", { service: p.service, port: portLabel, portNum: p.portid }),
          description: t("vulnDbDesc", { service: p.service, port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      } else if ((p.portid === 80 || svc === "http") && !openPortsSet.has(443)) {
        addFinding({
          source: t("srcHeuristic"),
          port: portLabel,
          cve: "",
          cvss: "",
          severity: t("sevMedium"),
          title: t("vulnHttpTitle", { port: portLabel, portNum: p.portid }),
          description: t("vulnHttpDesc", { port: portLabel, portNum: p.portid }),
          evidence: `${portLabel} open ${p.service} ${p.product} ${p.version}`.trim()
        });
      }

      if (prodVer.includes("apache httpd 2.4.49") || prodVer.includes("apache httpd 2.4.50")) {
        addFinding({
          source: t("srcVersionSig"),
          port: portLabel,
          cve: "CVE-2021-41773",
          cvss: "9.8",
          severity: t("sevCritical"),
          title: t("vulnApacheTitle"),
          description: t("vulnApacheDesc"),
          evidence: `${p.product} ${p.version}`
        });
      }
      if (prodVer.includes("vsftpd 2.3.4")) {
        addFinding({
          source: t("srcVersionSig"),
          port: portLabel,
          cve: "CVE-2011-2523",
          cvss: "10.0",
          severity: t("sevCritical"),
          title: t("vulnVsftpdTitle"),
          description: t("vulnVsftpdDesc"),
          evidence: `${p.product} ${p.version}`
        });
      }
    });

    findings.sort((a, b) => getSeverityRank(b.severity) - getSeverityRank(a.severity));
    return findings;
  }

  /* ======================================================================
     6. PARSER XML DO NMAP (SOMENTE HOSTS ONLINE + PTR + OS + SCRIPTS)
     ====================================================================== */
  function extractOnlineHostsFromXML(xmlText) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(xmlText, "application/xml");

    const parseError = doc.querySelector("parsererror");
    if (parseError) {
      throw new Error("O arquivo selecionado não é um XML válido.");
    }

    const nmaprun = doc.querySelector("nmaprun");
    if (!nmaprun) {
      throw new Error("Estrutura <nmaprun> não encontrada. Certifique-se de usar a saída -oX do Nmap.");
    }

    const scanInfo = {
      scanner: nmaprun.getAttribute("scanner") || "nmap",
      args: nmaprun.getAttribute("args") || "",
      startStr: nmaprun.getAttribute("startstr") || "",
      version: nmaprun.getAttribute("version") || "",
      hasTraceroute: false
    };

    const hostNodes = Array.from(nmaprun.querySelectorAll("host"));
    let offlineCount = 0;
    const onlineHosts = [];

    hostNodes.forEach((hostEl, idx) => {
      const statusEl = hostEl.querySelector("status");
      const status = statusEl ? (statusEl.getAttribute("state") || "unknown").toLowerCase() : "unknown";
      const reason = statusEl ? statusEl.getAttribute("reason") || "" : "";

      if (status !== "up") {
        offlineCount++;
        return;
      }

      let ipv4 = "";
      let ipv6 = "";
      let mac = "";
      let vendor = "";
      hostEl.querySelectorAll("address").forEach(addrEl => {
        const type = addrEl.getAttribute("addrtype");
        if (type === "ipv4") {
          ipv4 = addrEl.getAttribute("addr") || "";
        } else if (type === "ipv6") {
          ipv6 = addrEl.getAttribute("addr") || "";
        } else if (type === "mac") {
          mac = addrEl.getAttribute("addr") || "";
          vendor = addrEl.getAttribute("vendor") || "";
        }
      });

      const ip = ipv4 || ipv6 || `host-${idx + 1}`;

      const hostnameRecords = Array.from(hostEl.querySelectorAll("hostnames hostname"))
        .map(h => ({
          name: h.getAttribute("name") || "",
          type: h.getAttribute("type") || "PTR"
        }))
        .filter(h => h.name);

      const ptrRecord = hostnameRecords.find(h => h.type.toUpperCase() === "PTR");
      const ptr = ptrRecord ? ptrRecord.name : "";
      const primaryHostname = ptr || (hostnameRecords[0] ? hostnameRecords[0].name : "");

      const osMatches = Array.from(hostEl.querySelectorAll("os osmatch")).map(osEl => {
        const classes = Array.from(osEl.querySelectorAll("osclass")).map(c => ({
          type: c.getAttribute("type") || "",
          vendor: c.getAttribute("vendor") || "",
          osfamily: c.getAttribute("osfamily") || "",
          osgen: c.getAttribute("osgen") || "",
          cpes: Array.from(c.querySelectorAll("cpe")).map(cpeEl => cpeEl.textContent.trim()).filter(Boolean)
        }));
        return {
          name: osEl.getAttribute("name") || "Desconhecido",
          accuracy: osEl.getAttribute("accuracy") || "?",
          classes
        };
      });
      const bestOS = osMatches.length > 0 ? osMatches[0] : null;
      const osCpes = bestOS ? Array.from(new Set(bestOS.classes.flatMap(c => c.cpes))) : [];
      const osClasses = bestOS ? bestOS.classes : [];

      const uptimeEl = hostEl.querySelector("uptime");
      const uptimeSeconds = uptimeEl ? uptimeEl.getAttribute("seconds") || "" : "";
      const lastBoot = uptimeEl ? uptimeEl.getAttribute("lastboot") || "" : "";

      const distanceEl = hostEl.querySelector("distance");
      const distance = distanceEl ? distanceEl.getAttribute("value") || "" : "";

      const tcpSeqEl = hostEl.querySelector("tcpsequence");
      const tcpSequence = tcpSeqEl ? tcpSeqEl.getAttribute("difficulty") || "" : "";

      const hostScripts = Array.from(hostEl.querySelectorAll("hostscript > script")).map(sEl => ({
        id: sEl.getAttribute("id") || "script",
        output: sEl.getAttribute("output") || ""
      }));

      const ports = Array.from(hostEl.querySelectorAll("ports port")).map(portEl => {
        const stateEl = portEl.querySelector("state");
        const svcEl = portEl.querySelector("service");
        const portScripts = Array.from(portEl.querySelectorAll(":scope > script")).map(sEl => ({
          id: sEl.getAttribute("id") || "script",
          output: sEl.getAttribute("output") || ""
        }));
        const svcCpes = svcEl
          ? Array.from(svcEl.querySelectorAll("cpe")).map(c => c.textContent.trim()).filter(Boolean)
          : [];

        return {
          protocol: portEl.getAttribute("protocol") || "tcp",
          portid: Number(portEl.getAttribute("portid")),
          state: stateEl ? stateEl.getAttribute("state") : "unknown",
          reason: stateEl ? stateEl.getAttribute("reason") || "" : "",
          service: svcEl ? svcEl.getAttribute("name") || "unknown" : "unknown",
          product: svcEl ? svcEl.getAttribute("product") || "" : "",
          version: svcEl ? svcEl.getAttribute("version") || "" : "",
          extrainfo: svcEl ? svcEl.getAttribute("extrainfo") || "" : "",
          cpes: svcCpes,
          scripts: portScripts
        };
      }).sort((a, b) => a.portid - b.portid);

      const hops = Array.from(hostEl.querySelectorAll("trace hop")).map(hopEl => ({
        ttl: Number(hopEl.getAttribute("ttl")),
        ipaddr: hopEl.getAttribute("ipaddr") || "",
        rtt: hopEl.getAttribute("rtt") || "",
        host: hopEl.getAttribute("host") || ""
      })).sort((a, b) => a.ttl - b.ttl);

      if (hops.length > 0) {
        scanInfo.hasTraceroute = true;
      }

      const hostObj = {
        id: `host_${ip}`,
        ip,
        ipv4,
        ipv6,
        mac,
        vendor,
        status,
        reason,
        ptr,
        hostname: primaryHostname,
        hostnameRecords,
        os: bestOS ? bestOS.name : "Não identificado",
        osAccuracy: bestOS ? bestOS.accuracy : "",
        osCpes,
        osClasses,
        deviceType: "iot",
        uptimeSeconds,
        uptimeFormatted: formatUptime(uptimeSeconds),
        lastBoot,
        distance,
        tcpSequence,
        subnet: getSubnet24(ip),
        hostScripts,
        ports,
        hops,
        vulnerabilities: []
      };

      hostObj.deviceType = detectDeviceType(hostObj);
      hostObj.vulnerabilities = analyzeHostVulnerabilities(hostObj);
      onlineHosts.push(hostObj);
    });

    return {
      scanInfo,
      allHostsCount: hostNodes.length,
      offlineHostsCount: offlineCount,
      onlineHosts
    };
  }

  function parseNmapXML(xmlText, fileName = "scan.xml") {
    const parsed = extractOnlineHostsFromXML(xmlText);
    const { scanInfo, allHostsCount, offlineHostsCount, onlineHosts } = parsed;

    state.scanInfo = { ...scanInfo, fileName };
    state.allHostsCount = allHostsCount;
    state.offlineHostsCount = offlineHostsCount;
    state.hosts = onlineHosts;

    closeHostDrawer();
    updateHeaderAndDropzone();
    applyFiltersAndRender();
    const offlinePart = offlineHostsCount > 0 ? t("xmlOfflinePart", { count: offlineHostsCount }) : "";
    showToast(t("xmlLoadedToast", { online: onlineHosts.length, offlinePart }));
  }

  /* ======================================================================
     7. ATUALIZAÇÃO DE METADADOS, KPIs E FILTROS
     ====================================================================== */
  function updateHeaderAndDropzone() {
    dom.dropzone.classList.add("compact");
    dom.dropzoneTitle.innerHTML = t("dropTitleActive", { file: escapeHtml(state.scanInfo.fileName) });
    dom.dropzoneSubtitle.textContent = t("dropSubtitleActive");

    const metaParts = [];
    if (state.scanInfo.version) metaParts.push(`Nmap ${state.scanInfo.version}`);
    if (state.scanInfo.startStr) metaParts.push(state.scanInfo.startStr);
    if (state.scanInfo.args) metaParts.push(`${currentLang === "en" ? "Command" : "Comando"}: ${state.scanInfo.args}`);
    dom.scanMetaInfo.textContent = metaParts.join(" • ") || (currentLang === "en" ? "Scan loaded locally" : "Scan carregado localmente");

    dom.dashboardContent.classList.remove("hidden");
    requestAnimationFrame(() => {
      graphEngine.resize();
      graphEngine.resetView();
      graphEngine.render();
    });
  }

  function computeKPIs(hosts) {
    let openPortsCount = 0;
    let totalVulnsCount = 0;
    let vulnHostsCount = 0;
    const uniqueServices = new Set();

    hosts.forEach(h => {
      if (h.vulnerabilities.length > 0) {
        vulnHostsCount++;
        totalVulnsCount += h.vulnerabilities.length;
      }
      h.ports.forEach(p => {
        if (p.state === "open") {
          openPortsCount++;
          if (p.service && p.service !== "unknown") {
            uniqueServices.add(p.service.toLowerCase());
          }
        }
      });
    });

    dom.statActiveHosts.textContent = hosts.length;
    dom.statOfflineHidden.textContent = t("offlineHidden", { count: state.offlineHostsCount });
    dom.statOpenPorts.textContent = openPortsCount;
    dom.statTotalVulns.textContent = totalVulnsCount;
    dom.statVulnHostsCount.textContent = t("vulnHosts", { count: vulnHostsCount });
    dom.statUniqueServices.textContent = uniqueServices.size;
  }

  function applyFiltersAndRender() {
    const query = state.searchTerm.trim().toLowerCase();
    const portFilter = state.portStateFilter;
    const devFilter = state.deviceTypeFilter;
    const sevFilter = state.severityFilter;

    state.filteredHosts = state.hosts.map(host => {
      if (state.onlyVulnerable && host.vulnerabilities.length === 0) {
        return null;
      }

      if (devFilter !== "all" && host.deviceType !== devFilter) {
        return null;
      }

      const matchingVulns = sevFilter === "all"
        ? host.vulnerabilities
        : host.vulnerabilities.filter(v => {
            const rank = getSeverityRank(v.severity);
            if (sevFilter === "critical") return rank === 4;
            if (sevFilter === "high") return rank === 3;
            if (sevFilter === "medium") return rank === 2;
            return rank === 1;
          });

      if (sevFilter !== "all" && matchingVulns.length === 0) {
        return null;
      }

      const matchingPortsByState = host.ports.filter(p => {
        if (portFilter === "all") return true;
        if (portFilter === "open|filtered") return p.state === "open" || p.state === "filtered" || p.state === "open|filtered";
        return p.state === portFilter;
      });

      const baseHostObj = {
        ...host,
        vulnerabilities: matchingVulns
      };

      if (!query) {
        if (portFilter !== "all" && matchingPortsByState.length === 0) return null;
        return { ...baseHostObj, visiblePorts: matchingPortsByState };
      }

      const hostMatchesText =
        host.ip.toLowerCase().includes(query) ||
        host.ptr.toLowerCase().includes(query) ||
        host.hostname.toLowerCase().includes(query) ||
        host.os.toLowerCase().includes(query) ||
        host.vendor.toLowerCase().includes(query) ||
        host.subnet.toLowerCase().includes(query) ||
        matchingVulns.some(v =>
          v.title.toLowerCase().includes(query) ||
          v.cve.toLowerCase().includes(query) ||
          v.severity.toLowerCase().includes(query)
        );

      const portsMatchingQuery = matchingPortsByState.filter(p =>
        String(p.portid).includes(query) ||
        p.service.toLowerCase().includes(query) ||
        p.product.toLowerCase().includes(query) ||
        p.version.toLowerCase().includes(query)
      );

      if (hostMatchesText) {
        return { ...baseHostObj, visiblePorts: matchingPortsByState };
      }
      if (portsMatchingQuery.length > 0) {
        return { ...baseHostObj, visiblePorts: portsMatchingQuery };
      }
      return null;
    }).filter(Boolean);

    computeKPIs(state.hosts);
    renderHostsTable();
    renderVulnerabilitiesTab();
    renderMatrix();
    renderChartsTab();
    graphEngine.rebuildFromHosts(state.filteredHosts, state.scanInfo.hasTraceroute);
  }

  /* ======================================================================
     8. ABA 2: RENDERIZAÇÃO DA TABELA EXPANSÍVEL & EXPORTAÇÃO JSON/CSV
     ====================================================================== */
  function renderHostsTable() {
    const list = state.filteredHosts;
    dom.visibleHostsCount.textContent = list.length;

    if (list.length === 0) {
      dom.hostListContainer.innerHTML = `<div class="empty-state">${t("noHostsFilter")}</div>`;
      return;
    }

    dom.hostListContainer.innerHTML = list.map(host => {
      const openPorts = host.visiblePorts.filter(p => p.state === "open");
      const previewBadges = openPorts.slice(0, 7).map(p => {
        const cls = getServiceCategoryClass(p.portid, p.service);
        return `<span class="badge ${cls}">${p.portid}/${escapeHtml(p.service)}</span>`;
      }).join("");

      const extraCount = openPorts.length > 7 ? `<span class="badge svc-default">+${openPorts.length - 7}</span>` : "";
      const noOpenTag = openPorts.length === 0 ? `<span class="badge badge-filtered">${t("noOpenPortsBadge")}</span>` : "";

      const topSev = host.vulnerabilities.length > 0 ? host.vulnerabilities[0].severity : null;
      const vulnSummaryBadge = topSev
        ? `<span class="badge ${getSeverityBadgeClass(topSev)}">${escapeHtml(t("alertsBadge", { count: host.vulnerabilities.length, severity: topSev }))}</span>`
        : "";

      const portRows = host.visiblePorts.length > 0
        ? host.visiblePorts.map(p => {
            const stateCls = getPortStateBadgeClass(p.state);
            const svcCls = getServiceCategoryClass(p.portid, p.service);
            const versionFull = [p.product, p.version, p.extrainfo].filter(Boolean).join(" ");
            const scriptsHtml = p.scripts.length > 0
              ? p.scripts.map(s => `<div class="nse-pre"><strong>[${escapeHtml(s.id)}]</strong>\n${escapeHtml(s.output.trim())}</div>`).join("")
              : "";
            return `
              <tr>
                <td class="kv-value"><strong>${p.portid}/${escapeHtml(p.protocol)}</strong></td>
                <td><span class="badge ${stateCls}">${escapeHtml(p.state)}</span></td>
                <td><span class="badge ${svcCls}">${escapeHtml(p.service)}</span></td>
                <td class="kv-label">
                  ${escapeHtml(versionFull || "—")}
                  ${p.cpes.length ? `<div class="kv-value" style="font-size: 0.7rem; color: var(--text-muted);">${escapeHtml(p.cpes.join(", "))}</div>` : ""}
                  ${scriptsHtml}
                </td>
                <td class="kv-value" style="font-size: 0.76rem; color: var(--text-muted);">${escapeHtml(p.reason || "—")}</td>
              </tr>
            `;
          }).join("")
        : `<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">${t("noPortsForFilter")}</td></tr>`;

      const hostVulnsHtml = host.vulnerabilities.length > 0
        ? `<div class="host-section-block">
            <div class="host-vuln-heading">
              ${t("hostVulnsSectionTitle", { count: host.vulnerabilities.length })}
            </div>
            ${host.vulnerabilities.map(v => `
              <div class="vuln-card ${getSeverityBorderClass(v.severity)}">
                <div class="vuln-card-header">
                  <span class="vuln-title">${escapeHtml(v.title)} ${v.port ? `<span class="kv-label" style="font-weight: 400;">(${escapeHtml(v.port)})</span>` : ""}</span>
                  <span class="badge ${getSeverityBadgeClass(v.severity)}">${escapeHtml(v.severity)} • ${escapeHtml(v.source)}</span>
                </div>
                <div class="kv-label">${escapeHtml(v.description)}</div>
              </div>
            `).join("")}
          </div>`
        : "";

      const hostScriptsHtml = host.hostScripts.length > 0
        ? `<div class="host-section-block">
            <div class="host-script-heading">
              ${t("hostScriptsTitle")}
            </div>
            ${host.hostScripts.map(s => `<div class="nse-pre"><strong>[${escapeHtml(s.id)}]</strong>\n${escapeHtml(s.output.trim())}</div>`).join("")}
          </div>`
        : "";

      return `
        <article class="host-card" data-host-ip="${escapeHtml(host.ip)}">
          <div class="host-card-header" role="button" tabindex="0">
            <div class="host-main-info">
              <span class="status-dot" title="${t("kpiOnline")}"></span>
              <span class="host-ip">${escapeHtml(host.ip)}</span>
              <span class="ptr-pill" title="${escapeHtml(getDeviceTypeLabel(host.deviceType))}">${getDeviceIconEmoji(host.deviceType)} ${escapeHtml(getDeviceTypeLabel(host.deviceType))}</span>
              ${host.ptr ? `<span class="ptr-pill" title="${t("drawerPtrLabel")}">PTR: ${escapeHtml(host.ptr)}</span>` : (host.hostname ? `<span class="host-hostname">(${escapeHtml(host.hostname)})</span>` : "")}
              <span class="host-os-tag">${escapeHtml(host.os)}${host.osAccuracy ? ` (${host.osAccuracy}%)` : ""}</span>
            </div>
            <div class="host-ports-preview">
              ${vulnSummaryBadge}${previewBadges}${extraCount}${noOpenTag}
            </div>
          </div>
          <div class="host-card-body">
            <div class="host-meta-row">
              <span><strong>${t("subnetLabel")}</strong> <code>${escapeHtml(host.subnet)}</code></span>
              ${host.mac ? `<span><strong>${t("macLabel")}</strong> <code>${escapeHtml(host.mac)}</code> (${escapeHtml(host.vendor || t("vendorUnknown"))})</span>` : ""}
              ${host.uptimeFormatted ? `<span><strong>${t("uptimeLabel")}</strong> ${escapeHtml(host.uptimeFormatted)}</span>` : ""}
              ${host.distance ? `<span><strong>${t("distanceLabel")}</strong> ${escapeHtml(host.distance)} ${t("hopsUnit")}</span>` : ""}
            </div>
            ${hostVulnsHtml}
            ${hostScriptsHtml}
            <div class="ports-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>${t("colPort")}</th>
                    <th>${t("colState")}</th>
                    <th>${t("colService")}</th>
                    <th>${t("colProductScript")}</th>
                    <th>${t("colReason")}</th>
                  </tr>
                </thead>
                <tbody>${portRows}</tbody>
              </table>
            </div>
          </div>
        </article>
      `;
    }).join("");

    dom.hostListContainer.querySelectorAll(".host-card-header").forEach(header => {
      header.addEventListener("click", () => {
        header.parentElement.classList.toggle("expanded");
      });
    });
  }

  /* ======================================================================
     9. ABA 3: RENDERIZAÇÃO DA ABA DE VULNERABILIDADES & RISCOS
     ====================================================================== */
  function renderVulnerabilitiesTab() {
    const allFindings = [];
    state.filteredHosts.forEach(host => {
      host.vulnerabilities.forEach(v => {
        allFindings.push({ host, finding: v });
      });
    });

    allFindings.sort((a, b) => getSeverityRank(b.finding.severity) - getSeverityRank(a.finding.severity));

    if (allFindings.length === 0) {
      dom.vulnsSummaryContainer.innerHTML = `<div class="empty-state">${t("noVulnsFilter")}</div>`;
      return;
    }

    dom.vulnsSummaryContainer.innerHTML = allFindings.map(({ host, finding }) => {
      const remediationHtml = window.NmapRemediationAdvisor
        ? window.NmapRemediationAdvisor.renderRemediationHtml(host, finding, currentLang, escapeHtml)
        : "";

      return `
        <div class="vuln-card vuln-card--consolidated ${getSeverityBorderClass(finding.severity)}">
          <div class="vuln-card-header">
            <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 0.55rem;">
              <span class="badge ${getSeverityBadgeClass(finding.severity)}">${escapeHtml(finding.severity)}</span>
              <span class="vuln-title vuln-title--lg">${escapeHtml(finding.title)}</span>
              <span class="kv-value" style="color: var(--accent-cyan); font-size: 0.82rem;">
                → ${escapeHtml(host.ip)}${host.ptr ? ` (${escapeHtml(host.ptr)})` : ""}
              </span>
              ${finding.port ? `<span class="badge svc-default">${escapeHtml(finding.port)}</span>` : ""}
            </div>
            <span class="kv-value" style="font-size: 0.74rem; color: var(--text-muted);">${escapeHtml(finding.source)}</span>
          </div>
          <div class="kv-label" style="margin-bottom: 0.45rem;">${escapeHtml(finding.description)}</div>
          ${finding.evidence ? `<pre class="nse-pre">${escapeHtml(finding.evidence)}</pre>` : ""}
          ${remediationHtml}
        </div>
      `;
    }).join("");
  }

  function exportData(format) {
    if (!state.filteredHosts.length) {
      showToast(t("noExportData"));
      return;
    }

    let content = "";
    let mimeType = "";
    let ext = "";

    if (format === "json") {
      const payload = {
        scanInfo: state.scanInfo,
        exportedAt: new Date().toISOString(),
        onlineHostsCount: state.filteredHosts.length,
        offlineHostsHidden: state.offlineHostsCount,
        hosts: state.filteredHosts
      };
      content = JSON.stringify(payload, null, 2);
      mimeType = "application/json;charset=utf-8";
      ext = "json";
    } else {
      const rows = [["IP", "PTR", "Status", "Sistema_Operacional", "MAC", "Vendor", "Alertas_Vulns", "Porta", "Protocolo", "Estado_Porta", "Servico", "Produto", "Versao"]];
      state.filteredHosts.forEach(h => {
        const vulnSummary = h.vulnerabilities.map(v => `${v.severity}:${v.title}`).join(" | ");
        if (h.visiblePorts.length === 0) {
          rows.push([h.ip, h.ptr, h.status, h.os, h.mac, h.vendor, vulnSummary, "", "", "", "", "", ""]);
        } else {
          h.visiblePorts.forEach(p => {
            rows.push([h.ip, h.ptr, h.status, h.os, h.mac, h.vendor, vulnSummary, p.portid, p.protocol, p.state, p.service, p.product, p.version]);
          });
        }
      });
      content = rows.map(r => r.map(val => `"${String(val ?? "").replace(/"/g, '""')}"`).join(",")).join("\n");
      mimeType = "text/csv;charset=utf-8";
      ext = "csv";
    }

    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `nmap-mapper-online-export.${ext}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(t("exportSuccess", { ext: ext.toUpperCase() }));
  }

  /* ======================================================================
     10. ABA 4: MATRIZ HOST × PORTA
     ====================================================================== */
  function renderMatrix() {
    const hosts = state.filteredHosts;
    if (!hosts.length) {
      dom.matrixContainer.innerHTML = `<div class="empty-state">${t("noMatrixData")}</div>`;
      return;
    }

    const portMap = new Map();
    hosts.forEach(h => {
      h.visiblePorts.forEach(p => {
        if (!portMap.has(p.portid)) {
          portMap.set(p.portid, p.service || "");
        }
      });
    });

    const sortedPorts = Array.from(portMap.entries()).sort((a, b) => a[0] - b[0]);

    if (sortedPorts.length === 0) {
      dom.matrixContainer.innerHTML = `<div class="empty-state">${t("noMatrixPorts")}</div>`;
      return;
    }

    const thead = `
      <thead>
        <tr>
          <th>${t("matrixHostHeader")}</th>
          ${sortedPorts.map(([portId, svc]) => `
            <th>
              <div class="kv-value">${portId}</div>
              <div class="kv-label" style="font-size: 0.66rem; color: var(--text-muted); font-weight: 400;">${escapeHtml(svc)}</div>
            </th>
          `).join("")}
        </tr>
      </thead>
    `;

    const tbody = `
      <tbody>
        ${hosts.map(h => {
          const hostPortLookup = new Map(h.visiblePorts.map(p => [p.portid, p]));
          return `
            <tr>
              <td>
                <div>${escapeHtml(h.ip)}</div>
                ${h.ptr ? `<div class="kv-value" style="font-size: 0.7rem; color: var(--accent-cyan); font-weight: 400;">PTR: ${escapeHtml(h.ptr)}</div>` : ""}
              </td>
              ${sortedPorts.map(([portId]) => {
                const p = hostPortLookup.get(portId);
                if (!p) return `<td class="matrix-cell-empty">·</td>`;
                if (p.state === "open") return `<td class="matrix-cell-open" title="${escapeHtml(h.ip)}:${portId} (${escapeHtml(p.service)})">OPEN</td>`;
                return `<td class="matrix-cell-filtered" title="${escapeHtml(p.state)}">${escapeHtml(p.state.toUpperCase())}</td>`;
              }).join("")}
            </tr>
          `;
        }).join("")}
      </tbody>
    `;

    dom.matrixContainer.innerHTML = `<table class="matrix-table">${thead}${tbody}</table>`;
  }

  /* ======================================================================
     10B. ABA 5: GRÁFICOS DE SERVIÇOS E SISTEMAS OPERACIONAIS
     ====================================================================== */
  function renderChartsTab() {
    const hosts = state.filteredHosts;
    if (!hosts.length) {
      dom.chartsGridContainer.innerHTML = `<div class="empty-state">${t("chartNoData")}</div>`;
      return;
    }

    const serviceCounts = new Map();
    const osCounts = new Map();

    hosts.forEach(h => {
      const osLabel = h.os || "Desconhecido";
      osCounts.set(osLabel, (osCounts.get(osLabel) || 0) + 1);

      h.visiblePorts.forEach(p => {
        if (p.state === "open") {
          const svcLabel = `${p.portid}/${p.protocol} (${p.service || "unknown"})`;
          serviceCounts.set(svcLabel, (serviceCounts.get(svcLabel) || 0) + 1);
        }
      });
    });

    const topServices = Array.from(serviceCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 12);

    const topOs = Array.from(osCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10);

    const maxSvc = topServices.length > 0 ? topServices[0][1] : 1;
    const maxOs = topOs.length > 0 ? topOs[0][1] : 1;

    const servicesHtml = topServices.length > 0
      ? topServices.map(([label, count]) => {
          const pct = Math.max(4, Math.round((count / maxSvc) * 100));
          return `
            <div class="bar-row">
              <div class="bar-row-meta">
                <span class="bar-row-label" title="${escapeHtml(label)}">${escapeHtml(label)}</span>
                <span class="bar-row-value">${count}</span>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width: ${pct}%"></div></div>
            </div>
          `;
        }).join("")
      : `<div class="kv-label">${t("chartNoData")}</div>`;

    const osHtml = topOs.length > 0
      ? topOs.map(([label, count]) => {
          const pct = Math.max(4, Math.round((count / maxOs) * 100));
          return `
            <div class="bar-row">
              <div class="bar-row-meta">
                <span class="bar-row-label" title="${escapeHtml(label)}">${escapeHtml(label)}</span>
                <span class="bar-row-value">${count}</span>
              </div>
              <div class="bar-track"><div class="bar-fill bar-fill--os" style="width: ${pct}%"></div></div>
            </div>
          `;
        }).join("")
      : `<div class="kv-label">${t("chartNoData")}</div>`;

    dom.chartsGridContainer.innerHTML = `
      <div class="chart-card">
        <h3>${t("chartServicesTitle")}</h3>
        ${servicesHtml}
      </div>
      <div class="chart-card">
        <h3>${t("chartOsTitle")}</h3>
        ${osHtml}
      </div>
    `;
  }

  /* ======================================================================
     10C. ABA 6: COMPARAÇÃO ENTRE DOIS SCANS XML (DIFF)
     ====================================================================== */
  function runScanComparison() {
    if (!state.diffBaselineXml) {
      showToast(t("diffNeedBaseline"));
      return;
    }

    try {
      const baseParsed = extractOnlineHostsFromXML(state.diffBaselineXml);
      let targetHosts = state.hosts;

      if (state.diffTargetXml) {
        const targetParsed = extractOnlineHostsFromXML(state.diffTargetXml);
        targetHosts = targetParsed.onlineHosts;
      }

      const baseMap = new Map(baseParsed.onlineHosts.map(h => [h.ip, h]));
      const targetMap = new Map(targetHosts.map(h => [h.ip, h]));

      const addedHosts = targetHosts.filter(h => !baseMap.has(h.ip));
      const removedHosts = baseParsed.onlineHosts.filter(h => !targetMap.has(h.ip));

      const portChanges = [];
      const newVulns = [];

      targetHosts.forEach(tHost => {
        const bHost = baseMap.get(tHost.ip);
        const baseOpen = new Set((bHost ? bHost.ports : []).filter(p => p.state === "open").map(p => `${p.portid}/${p.protocol}`));
        const targetOpen = new Set(tHost.ports.filter(p => p.state === "open").map(p => `${p.portid}/${p.protocol}`));

        targetOpen.forEach(pk => {
          if (!baseOpen.has(pk)) {
            portChanges.push({ ip: tHost.ip, ptr: tHost.ptr, port: pk, status: t("diffPortOpened") });
          }
        });

        baseOpen.forEach(pk => {
          if (!targetOpen.has(pk)) {
            portChanges.push({ ip: tHost.ip, ptr: tHost.ptr, port: pk, status: t("diffPortClosed") });
          }
        });

        const baseVulnKeys = new Set((bHost ? bHost.vulnerabilities : []).map(v => `${v.port || "host"}|${v.title}`));
        tHost.vulnerabilities.forEach(v => {
          const vk = `${v.port || "host"}|${v.title}`;
          if (!baseVulnKeys.has(vk)) {
            newVulns.push({ ip: tHost.ip, ptr: tHost.ptr, finding: v });
          }
        });
      });

      const renderList = (items, formatter) => items.length
        ? items.map(it => `<div class="diff-item">${formatter(it)}</div>`).join("")
        : `<div class="kv-label">${t("diffNoneItem")}</div>`;

      dom.diffResultContainer.innerHTML = `
        <div class="diff-cards">
          <div class="diff-metric"><span>${t("diffAddedHosts")}</span><strong>+${addedHosts.length}</strong></div>
          <div class="diff-metric"><span>${t("diffRemovedHosts")}</span><strong>-${removedHosts.length}</strong></div>
          <div class="diff-metric"><span>${t("diffPortChanges")}</span><strong>${portChanges.length}</strong></div>
          <div class="diff-metric"><span>${t("diffNewVulns")}</span><strong>+${newVulns.length}</strong></div>
        </div>

        <div class="diff-section">
          <h4>${t("diffAddedHosts")} (${addedHosts.length})</h4>
          ${renderList(addedHosts, h => `${escapeHtml(h.ip)}${h.ptr ? ` (${escapeHtml(h.ptr)})` : ""} — ${escapeHtml(h.os)}`)}
        </div>

        <div class="diff-section">
          <h4>${t("diffRemovedHosts")} (${removedHosts.length})</h4>
          ${renderList(removedHosts, h => `${escapeHtml(h.ip)}${h.ptr ? ` (${escapeHtml(h.ptr)})` : ""} — ${escapeHtml(h.os)}`)}
        </div>

        <div class="diff-section">
          <h4>${t("diffPortChanges")} (${portChanges.length})</h4>
          ${renderList(portChanges, c => `[${escapeHtml(c.status)}] ${escapeHtml(c.ip)}${c.ptr ? ` (${escapeHtml(c.ptr)})` : ""} → ${escapeHtml(c.port)}`)}
        </div>

        <div class="diff-section">
          <h4>${t("diffNewVulns")} (${newVulns.length})</h4>
          ${renderList(newVulns, n => `[${escapeHtml(n.finding.severity)}] ${escapeHtml(n.ip)}${n.ptr ? ` (${escapeHtml(n.ptr)})` : ""} → ${escapeHtml(n.finding.title)} (${escapeHtml(n.finding.port || "host")})`)}
        </div>
      `;
    } catch (err) {
      showToast(`${t("diffErrorPrefix")}: ${err.message}`);
    }
  }

  /* ======================================================================
     11. PAINEL LATERAL COMPLETO DE INSPEÇÃO DA MÁQUINA (DRAWER)
     ====================================================================== */
  function openHostDrawer(node) {
    if (!node) return;
    state.selectedNodeId = node.id;

    if (node.type === "scanner") {
      dom.drawerTitle.textContent = t("drawerScannerTitle");
      dom.drawerSubtitle.textContent = t("drawerScannerSub");
      dom.drawerBody.innerHTML = `
        <div class="detail-group">
          <h4>${t("drawerExecInfo")}</h4>
          <div class="kv-grid">
            <span class="kv-label">Scanner:</span><span class="kv-value">${escapeHtml(state.scanInfo.scanner)} ${escapeHtml(state.scanInfo.version)}</span>
            <span class="kv-label">${t("drawerStartLabel")}</span><span class="kv-value">${escapeHtml(state.scanInfo.startStr || "N/A")}</span>
            <span class="kv-label">${t("drawerOnlineLabel")}</span><span class="kv-value">${escapeHtml(t("drawerOnlineVal", { online: state.hosts.length, offline: state.offlineHostsCount }))}</span>
            <span class="kv-label">Traceroute:</span><span class="kv-value">${escapeHtml(state.scanInfo.hasTraceroute ? t("drawerTraceValYes") : t("drawerTraceValNo"))}</span>
            <span class="kv-label">${t("drawerArgsLabel")}</span><span class="kv-value">${escapeHtml(state.scanInfo.args || "N/A")}</span>
          </div>
        </div>
      `;
      dom.hostDrawer.classList.add("open");
      return;
    }

    if (node.type === "subnet") {
      dom.drawerTitle.textContent = node.label;
      dom.drawerSubtitle.textContent = t("drawerSubnetSub");
      dom.drawerBody.innerHTML = `
        <div class="detail-group">
          <h4>${t("drawerSubnetSummary")}</h4>
          <div class="kv-grid">
            <span class="kv-label">CIDR:</span><span class="kv-value">${escapeHtml(node.label)}</span>
            <span class="kv-label">${t("drawerSubnetHosts")}</span><span class="kv-value">${node.childCount || 0}</span>
          </div>
          <p class="kv-label" style="font-size: 0.8rem; margin-top: 0.75rem;">
            ${t("drawerSubnetTip")}
          </p>
        </div>
      `;
      dom.hostDrawer.classList.add("open");
      return;
    }

    const host = node.hostData;
    dom.drawerTitle.textContent = node.ip;
    dom.drawerSubtitle.textContent = (host && host.ptr) ? `PTR: ${host.ptr}` : (node.hostname || t("drawerHopRouter"));

    if (!host) {
      dom.drawerBody.innerHTML = `
        <div class="detail-group">
          <h4>${t("drawerHopTitle")}</h4>
          <div class="kv-grid">
            <span class="kv-label">IP:</span><span class="kv-value">${escapeHtml(node.ip)}</span>
            <span class="kv-label">PTR / Host:</span><span class="kv-value">${escapeHtml(node.hostname || t("drawerHopNotResolved"))}</span>
            <span class="kv-label">${t("drawerHopTtlLabel")}</span><span class="kv-value">${node.hopTtl || "?"}</span>
          </div>
          <p class="kv-label" style="font-size: 0.8rem; margin-top: 0.75rem;">
            ${t("drawerHopNote")}
          </p>
        </div>
      `;
      dom.hostDrawer.classList.add("open");
      return;
    }

    const allNamesText = host.hostnameRecords.length > 0
      ? host.hostnameRecords.map(r => `${r.name} [${r.type}]`).join(", ")
      : t("drawerHostnamesUnresolved");

    const vulnsSection = host.vulnerabilities.length > 0
      ? `<div class="detail-group">
          <h4 class="host-vuln-heading">${t("drawerVulnsSectionTitle", { count: host.vulnerabilities.length })}</h4>
          ${host.vulnerabilities.map(v => `
            <div class="vuln-card ${getSeverityBorderClass(v.severity)}">
              <div class="vuln-card-header">
                <span class="vuln-title">${escapeHtml(v.title)}</span>
                <span class="badge ${getSeverityBadgeClass(v.severity)}">${escapeHtml(v.severity)}</span>
              </div>
              <div class="kv-label" style="font-size: 0.76rem;">
                ${v.port ? `<strong>${t("drawerPortLabel")}</strong> ${escapeHtml(v.port)} • ` : ""}<strong>${t("drawerSourceLabel")}</strong> ${escapeHtml(v.source)}
              </div>
              <div class="kv-value" style="margin-top: 3px;">${escapeHtml(v.description)}</div>
              ${v.evidence ? `<pre class="nse-pre">${escapeHtml(v.evidence)}</pre>` : ""}
            </div>
          `).join("")}
        </div>`
      : `<div class="detail-group">
          <h4>${t("tabVulns")}</h4>
          <span class="badge badge-open">${t("noVulnsDetectedBadge")}</span>
        </div>`;

    const hostScriptsSection = host.hostScripts.length > 0
      ? `<div class="detail-group">
          <h4>${t("hostScriptsCountTitle", { count: host.hostScripts.length })}</h4>
          ${host.hostScripts.map(s => `
            <div style="margin-bottom: 0.5rem;">
              <div class="kv-value" style="font-size: 0.76rem; color: var(--accent-cyan); font-weight: 700;">${escapeHtml(s.id)}</div>
              <pre class="nse-pre">${escapeHtml(s.output.trim())}</pre>
            </div>
          `).join("")}
        </div>`
      : "";

    const hopsHtml = host.hops.length > 0
      ? `<div class="hop-chain">
          <span class="hop-pill"><strong>${t("drawerOriginPill")}</strong></span>
          ${host.hops.map(h => `<span>→</span><span class="hop-pill">TTL ${h.ttl}: <strong>${escapeHtml(h.ipaddr)}</strong> ${h.rtt ? `(${escapeHtml(h.rtt)}ms)` : ""}</span>`).join("")}
        </div>`
      : `<span class="kv-label" style="font-size: 0.8rem; color: var(--text-muted);">${escapeHtml(t("drawerNoTrace", { subnet: host.subnet }))}</span>`;

    const portsHtml = host.ports.length > 0
      ? `<table>
          <thead>
            <tr><th>${t("colPort")}</th><th>${t("colState")}</th><th>${t("colServiceVersionNse")}</th></tr>
          </thead>
          <tbody>
            ${host.ports.map(p => {
              const stateCls = getPortStateBadgeClass(p.state);
              const svcCls = getServiceCategoryClass(p.portid, p.service);
              const ver = [p.product, p.version, p.extrainfo].filter(Boolean).join(" ");
              const pScripts = p.scripts.map(s => `<pre class="nse-pre"><strong>[${escapeHtml(s.id)}]</strong>\n${escapeHtml(s.output.trim())}</pre>`).join("");
              return `
                <tr>
                  <td class="kv-value" style="font-weight: 700; vertical-align: top;">${p.portid}/${escapeHtml(p.protocol)}</td>
                  <td style="vertical-align: top;"><span class="badge ${stateCls}">${escapeHtml(p.state)}</span></td>
                  <td>
                    <span class="badge ${svcCls}">${escapeHtml(p.service)}</span>
                    ${ver ? `<div class="kv-label" style="font-size: 0.74rem; margin-top: 3px;">${escapeHtml(ver)}</div>` : ""}
                    ${p.cpes.length ? `<div class="kv-value" style="font-size: 0.68rem; color: var(--text-muted); margin-top: 2px;">${escapeHtml(p.cpes.join(", "))}</div>` : ""}
                    ${pScripts}
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>`
      : `<p class="kv-label" style="font-size: 0.8rem; color: var(--text-muted);">${t("drawerNoPorts")}</p>`;

    dom.drawerBody.innerHTML = `
      ${vulnsSection}

      <div class="detail-group">
        <h4>${t("drawerIdSection")}</h4>
        <div class="kv-grid">
          <span class="kv-label">${t("drawerDeviceTypeLabel")}</span><span class="kv-value">${getDeviceIconEmoji(host.deviceType)} ${escapeHtml(getDeviceTypeLabel(host.deviceType))}</span>
          <span class="kv-label">IPv4 / IPv6:</span><span class="kv-value">${escapeHtml(host.ip)}${host.ipv4 && host.ipv6 ? ` / ${escapeHtml(host.ipv6)}` : ""}</span>
          <span class="kv-label">${t("drawerPtrLabel")}</span><span class="kv-value" style="color: var(--accent-cyan); font-weight: 700;">${escapeHtml(host.ptr || t("drawerNoPtr"))}</span>
          <span class="kv-label">${t("drawerHostnamesLabel")}</span><span class="kv-value">${escapeHtml(allNamesText)}</span>
          <span class="kv-label">${t("drawerStatusLabel")}</span><span class="kv-value" style="color: var(--accent-emerald);">${escapeHtml(t("drawerOnlineStatus", { status: host.status, reason: host.reason }))}</span>
          <span class="kv-label">${t("drawerOsLabel")}</span><span class="kv-value">${escapeHtml(host.os)} ${host.osAccuracy ? `(${host.osAccuracy}%)` : ""}</span>
          ${host.osCpes.length ? `<span class="kv-label">OS CPE:</span><span class="kv-value" style="font-size: 0.74rem;">${escapeHtml(host.osCpes.join(", "))}</span>` : ""}
          <span class="kv-label">${t("drawerMacLabel")}</span><span class="kv-value">${host.mac ? `${escapeHtml(host.mac)} (${escapeHtml(host.vendor || "N/A")})` : t("drawerNoMac")}</span>
          ${host.uptimeFormatted ? `<span class="kv-label">${t("uptimeLabel")}</span><span class="kv-value">${escapeHtml(host.uptimeFormatted)}${host.lastBoot ? ` (${t("drawerBootLabel")} ${escapeHtml(host.lastBoot)})` : ""}</span>` : ""}
          ${host.distance ? `<span class="kv-label">${t("distanceLabel")}</span><span class="kv-value">${escapeHtml(host.distance)} ${t("hopsUnitDrawer")}</span>` : ""}
          ${host.tcpSequence ? `<span class="kv-label">${t("drawerTcpSeqLabel")}</span><span class="kv-value">${escapeHtml(host.tcpSequence)}</span>` : ""}
        </div>
      </div>

      ${hostScriptsSection}

      <div class="detail-group">
        <h4>${t("drawerRouteSection")}</h4>
        ${hopsHtml}
      </div>

      <div class="detail-group">
        <h4>${t("drawerPortsSection", { count: host.ports.length })}</h4>
        ${portsHtml}
      </div>
    `;

    dom.hostDrawer.classList.add("open");
  }

  function closeHostDrawer() {
    state.selectedNodeId = null;
    dom.hostDrawer.classList.remove("open");
  }

  /* ======================================================================
     12. ENGINE DE TOPOLOGIA INTERATIVA EM HTML5 CANVAS (FORCE & RADIAL)
     ====================================================================== */
  class TopologyGraphEngine {
    constructor(canvas, container, tooltip) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.container = container;
      this.tooltip = tooltip;

      this.nodes = [];
      this.edges = [];
      this.layoutMode = "force";

      this.camera = { x: 0, y: 0, zoom: 1 };
      this.isPanning = false;
      this.draggedNode = null;
      this.hoveredNode = null;
      this.lastPointer = { x: 0, y: 0 };
      this.pointerDownPos = { x: 0, y: 0 };

      this.width = 800;
      this.height = 600;
      this.alpha = 1;

      this.bindEvents();
      this.resize();
      this.startLoop();
    }

    resize() {
      const rect = this.container.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;
      const dpr = window.devicePixelRatio || 1;
      this.width = rect.width;
      this.height = rect.height;
      this.canvas.width = rect.width * dpr;
      this.canvas.height = rect.height * dpr;
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    resetView() {
      this.camera.x = this.width / 2;
      this.camera.y = this.height / 2;
      this.camera.zoom = 1;
    }

    toggleLayout() {
      this.layoutMode = this.layoutMode === "force" ? "radial" : "force";
      dom.layoutLabel.textContent = this.layoutMode === "force" ? t("layoutForce") : t("layoutRadial");
      if (this.layoutMode === "radial") {
        this.computeRadialPositions();
      } else {
        this.alpha = 1;
      }
    }

    rebuildFromHosts(hosts, hasTraceroute) {
      const nodeMap = new Map();
      const edgeSet = new Set();
      const edges = [];

      nodeMap.set("scanner", {
        id: "scanner",
        type: "scanner",
        label: t("graphScannerLabel"),
        ip: "Localhost",
        depth: 0,
        radius: 22,
        color: "#38bdf8",
        x: 0,
        y: 0,
        vx: 0,
        vy: 0,
        fixed: true
      });

      const addEdge = (source, target) => {
        if (source === target) return;
        const key = `${source}->${target}`;
        if (!edgeSet.has(key)) {
          edgeSet.add(key);
          edges.push({ source, target });
        }
      };

      if (hasTraceroute) {
        hosts.forEach(host => {
          const hostNodeId = `host_${host.ip}`;
          const openCount = host.ports.filter(p => p.state === "open").length;
          const vulnCount = host.vulnerabilities.length;
          const maxSev = vulnCount > 0 ? host.vulnerabilities[0].severity : null;

          let nodeColor = openCount > 0 ? "#10b981" : "#f59e0b";
          if (getSeverityRank(maxSev) >= 3) nodeColor = "#f43f5e";
          else if (getSeverityRank(maxSev) === 2) nodeColor = "#f59e0b";

          nodeMap.set(hostNodeId, {
            id: hostNodeId,
            type: "host",
            deviceType: host.deviceType || "iot",
            label: host.ptr || host.hostname || host.ip,
            ip: host.ip,
            ptr: host.ptr,
            hostname: host.hostname,
            openCount,
            vulnCount,
            maxSev,
            hostData: host,
            depth: Math.max(1, host.hops.length),
            radius: vulnCount > 0 ? 20 : (openCount > 0 ? 18 : 16),
            color: nodeColor,
            x: (Math.random() - 0.5) * 320,
            y: (Math.random() - 0.5) * 320,
            vx: 0,
            vy: 0
          });

          if (host.hops.length === 0) {
            addEdge("scanner", hostNodeId);
          } else {
            let prevId = "scanner";
            host.hops.forEach((hop, i) => {
              const isLastHopAndTarget = (hop.ipaddr === host.ip) || (i === host.hops.length - 1 && hop.ipaddr === host.ip);
              const hopNodeId = isLastHopAndTarget ? hostNodeId : `host_${hop.ipaddr}`;

              if (!nodeMap.has(hopNodeId)) {
                const hopLower = `${hop.host || ""} ${hop.ipaddr || ""}`.toLowerCase();
                const inferredHopType = hopLower.includes("sw") ? "switch" : "router";
                nodeMap.set(hopNodeId, {
                  id: hopNodeId,
                  type: "hop",
                  deviceType: inferredHopType,
                  label: hop.host || hop.ipaddr,
                  ip: hop.ipaddr,
                  ptr: hop.host,
                  hostname: hop.host,
                  hopTtl: hop.ttl,
                  openCount: 0,
                  vulnCount: 0,
                  maxSev: null,
                  hostData: null,
                  depth: hop.ttl,
                  radius: 16,
                  color: "#a855f7",
                  x: (Math.random() - 0.5) * 240,
                  y: (Math.random() - 0.5) * 240,
                  vx: 0,
                  vy: 0
                });
              } else if (hopNodeId !== hostNodeId) {
                const existing = nodeMap.get(hopNodeId);
                if (existing.type === "host") {
                  existing.isRouter = true;
                  if (existing.hostData) existing.hostData.isRouter = true;
                }
              }

              addEdge(prevId, hopNodeId);
              prevId = hopNodeId;
            });

            if (prevId !== hostNodeId) {
              addEdge(prevId, hostNodeId);
            }
          }
        });
      } else {
        const subnetCounts = new Map();
        hosts.forEach(h => {
          subnetCounts.set(h.subnet, (subnetCounts.get(h.subnet) || 0) + 1);
        });

        subnetCounts.forEach((count, subnet) => {
          const subId = `subnet_${subnet}`;
          nodeMap.set(subId, {
            id: subId,
            type: "subnet",
            deviceType: "subnet",
            label: subnet,
            ip: subnet,
            childCount: count,
            depth: 1,
            radius: 17,
            color: "#a855f7",
            x: (Math.random() - 0.5) * 220,
            y: (Math.random() - 0.5) * 220,
            vx: 0,
            vy: 0
          });
          addEdge("scanner", subId);
        });

        hosts.forEach(host => {
          const hostNodeId = `host_${host.ip}`;
          const openCount = host.ports.filter(p => p.state === "open").length;
          const vulnCount = host.vulnerabilities.length;
          const maxSev = vulnCount > 0 ? host.vulnerabilities[0].severity : null;

          let nodeColor = openCount > 0 ? "#10b981" : "#f59e0b";
          if (getSeverityRank(maxSev) >= 3) nodeColor = "#f43f5e";
          else if (getSeverityRank(maxSev) === 2) nodeColor = "#f59e0b";

          nodeMap.set(hostNodeId, {
            id: hostNodeId,
            type: "host",
            deviceType: host.deviceType || "iot",
            label: host.ptr || host.hostname || host.ip,
            ip: host.ip,
            ptr: host.ptr,
            hostname: host.hostname,
            openCount,
            vulnCount,
            maxSev,
            hostData: host,
            depth: 2,
            radius: vulnCount > 0 ? 19 : (openCount > 0 ? 17 : 15),
            color: nodeColor,
            x: (Math.random() - 0.5) * 380,
            y: (Math.random() - 0.5) * 380,
            vx: 0,
            vy: 0
          });
          addEdge(`subnet_${host.subnet}`, hostNodeId);
        });
      }

      this.nodes = Array.from(nodeMap.values());
      this.edges = edges.map(e => ({
        source: nodeMap.get(e.source),
        target: nodeMap.get(e.target)
      })).filter(e => e.source && e.target);

      this.resetView();
      if (this.layoutMode === "radial") {
        this.computeRadialPositions();
      } else {
        this.alpha = 1;
      }
    }

    computeRadialPositions() {
      const layers = new Map();
      this.nodes.forEach(n => {
        const d = n.depth || 0;
        if (!layers.has(d)) layers.set(d, []);
        layers.get(d).push(n);
      });

      const sortedDepths = Array.from(layers.keys()).sort((a, b) => a - b);
      const ringStep = Math.min(this.width, this.height) / (Math.max(sortedDepths.length, 2) * 2.1);

      sortedDepths.forEach((depth, layerIdx) => {
        const group = layers.get(depth);
        if (depth === 0) {
          group.forEach(n => { n.x = 0; n.y = 0; });
          return;
        }
        const radius = layerIdx * Math.max(ringStep, 125);
        group.forEach((n, i) => {
          const angle = (2 * Math.PI * i) / group.length - Math.PI / 2;
          n.x = Math.cos(angle) * radius;
          n.y = Math.sin(angle) * radius;
          n.vx = 0;
          n.vy = 0;
        });
      });
    }

    stepPhysics() {
      if (this.layoutMode !== "force" || this.alpha < 0.005) return;

      const repulsion = 4800;
      const springLength = 125;
      const springStrength = 0.045;
      const damping = 0.82;

      for (let i = 0; i < this.nodes.length; i++) {
        const a = this.nodes[i];
        for (let j = i + 1; j < this.nodes.length; j++) {
          const b = this.nodes[j];
          let dx = b.x - a.x;
          let dy = b.y - a.y;
          let distSq = dx * dx + dy * dy;
          if (distSq < 1) {
            dx = (Math.random() - 0.5) * 2;
            dy = (Math.random() - 0.5) * 2;
            distSq = 4;
          }
          const dist = Math.sqrt(distSq);
          const force = (repulsion / distSq) * this.alpha;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;

          if (!a.fixed && a !== this.draggedNode) { a.vx -= fx; a.vy -= fy; }
          if (!b.fixed && b !== this.draggedNode) { b.vx += fx; b.vy += fy; }
        }
      }

      this.edges.forEach(edge => {
        const a = edge.source;
        const b = edge.target;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const displacement = dist - springLength;
        const force = displacement * springStrength * this.alpha;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;

        if (!a.fixed && a !== this.draggedNode) { a.vx += fx; a.vy += fy; }
        if (!b.fixed && b !== this.draggedNode) { b.vx -= fx; b.vy -= fy; }
      });

      this.nodes.forEach(n => {
        if (n.fixed || n === this.draggedNode) return;
        n.vx = (n.vx - n.x * 0.004 * this.alpha) * damping;
        n.vy = (n.vy - n.y * 0.004 * this.alpha) * damping;
        n.x += n.vx;
        n.y += n.vy;
      });

      this.alpha *= 0.985;
    }

    screenToWorld(sx, sy) {
      return {
        x: (sx - this.camera.x) / this.camera.zoom,
        y: (sy - this.camera.y) / this.camera.zoom
      };
    }

    findNodeAt(sx, sy) {
      const w = this.screenToWorld(sx, sy);
      for (let i = this.nodes.length - 1; i >= 0; i--) {
        const n = this.nodes[i];
        const dx = w.x - n.x;
        const dy = w.y - n.y;
        const hitRadius = n.radius + 6;
        if (dx * dx + dy * dy <= hitRadius * hitRadius) {
          return n;
        }
      }
      return null;
    }

    drawDeviceGlyph(ctx, node) {
      const r = node.radius * 0.52;
      const dt = node.deviceType || (node.type === "scanner" ? "scanner" : node.type === "subnet" ? "subnet" : "iot");

      ctx.save();
      ctx.translate(node.x, node.y);
      ctx.strokeStyle = "#f8fafc";
      ctx.fillStyle = "#f8fafc";
      ctx.lineWidth = 1.6;
      ctx.lineCap = "round";
      ctx.lineJoin = "round";

      if (dt === "mobile") {
        // Celular / Smartphone: retângulo vertical com botão/alto-falante
        const w = r * 0.95;
        const h = r * 1.45;
        ctx.strokeRect(-w / 2, -h / 2, w, h);
        ctx.beginPath();
        ctx.moveTo(-w * 0.22, -h / 2 + 2.5);
        ctx.lineTo(w * 0.22, -h / 2 + 2.5);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(0, h / 2 - 2.5, 1.1, 0, Math.PI * 2);
        ctx.fill();
      } else if (dt === "router") {
        // Roteador: caixa com setas horizontais opostas
        const w = r * 1.5;
        const h = r * 0.9;
        ctx.strokeRect(-w / 2, -h / 2 + 2, w, h);
        ctx.beginPath();
        ctx.moveTo(-w * 0.3, 2);
        ctx.lineTo(w * 0.3, 2);
        ctx.moveTo(w * 0.12, -1);
        ctx.lineTo(w * 0.3, 2);
        ctx.lineTo(w * 0.12, 5);
        ctx.stroke();
      } else if (dt === "switch") {
        // Switch: retângulo com portas/LEDs
        const w = r * 1.6;
        const h = r * 0.85;
        ctx.strokeRect(-w / 2, -h / 2, w, h);
        [-w * 0.28, 0, w * 0.28].forEach(px => {
          ctx.fillRect(px - 1.3, -1.3, 2.6, 2.6);
        });
      } else if (dt === "firewall") {
        // Firewall: escudo
        ctx.beginPath();
        ctx.moveTo(0, -r * 0.78);
        ctx.lineTo(r * 0.68, -r * 0.42);
        ctx.lineTo(r * 0.55, r * 0.38);
        ctx.lineTo(0, r * 0.82);
        ctx.lineTo(-r * 0.55, r * 0.38);
        ctx.lineTo(-r * 0.68, -r * 0.42);
        ctx.closePath();
        ctx.stroke();
      } else if (dt === "server") {
        // Servidor: torre/rack com dois compartimentos e LEDs
        const w = r * 1.25;
        const h = r * 1.5;
        ctx.strokeRect(-w / 2, -h / 2, w, h);
        ctx.beginPath();
        ctx.moveTo(-w / 2, 0);
        ctx.lineTo(w / 2, 0);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(-w * 0.22, -h * 0.25, 1.3, 0, Math.PI * 2);
        ctx.arc(-w * 0.22, h * 0.25, 1.3, 0, Math.PI * 2);
        ctx.fill();
      } else if (dt === "workstation") {
        // Desktop / Workstation: monitor + base
        const w = r * 1.5;
        const h = r * 1.05;
        ctx.strokeRect(-w / 2, -h / 2 - 1.5, w, h);
        ctx.beginPath();
        ctx.moveTo(0, h / 2 - 1.5);
        ctx.lineTo(0, h / 2 + 2.5);
        ctx.moveTo(-w * 0.28, h / 2 + 2.5);
        ctx.lineTo(w * 0.28, h / 2 + 2.5);
        ctx.stroke();
      } else if (dt === "scanner") {
        // Scanner: mira/radar
        ctx.beginPath();
        ctx.arc(0, 0, r * 0.65, 0, Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(0, 0, 2, 0, Math.PI * 2);
        ctx.fill();
      } else {
        // IoT / Sub-rede: losango/nó
        ctx.beginPath();
        ctx.moveTo(0, -r * 0.65);
        ctx.lineTo(r * 0.65, 0);
        ctx.lineTo(0, r * 0.65);
        ctx.lineTo(-r * 0.65, 0);
        ctx.closePath();
        ctx.stroke();
      }

      ctx.restore();
    }

    render() {
      const ctx = this.ctx;
      ctx.clearRect(0, 0, this.width, this.height);

      ctx.save();
      ctx.translate(this.camera.x, this.camera.y);
      ctx.scale(this.camera.zoom, this.camera.zoom);

      if (this.layoutMode === "radial" && this.nodes.length > 1) {
        ctx.strokeStyle = "rgba(56, 189, 248, 0.09)";
        ctx.lineWidth = 1;
        ctx.setLineDash([4, 6]);
        [130, 260, 390].forEach(r => {
          ctx.beginPath();
          ctx.arc(0, 0, r, 0, Math.PI * 2);
          ctx.stroke();
        });
        ctx.setLineDash([]);
      }

      this.edges.forEach(edge => {
        const isHighlighted =
          this.hoveredNode &&
          (edge.source === this.hoveredNode || edge.target === this.hoveredNode);

        ctx.beginPath();
        ctx.moveTo(edge.source.x, edge.source.y);
        ctx.lineTo(edge.target.x, edge.target.y);
        ctx.strokeStyle = isHighlighted ? "#38bdf8" : "rgba(100, 116, 139, 0.38)";
        ctx.lineWidth = isHighlighted ? 2.4 : 1.3;
        ctx.stroke();

        const midX = (edge.source.x + edge.target.x) / 2;
        const midY = (edge.source.y + edge.target.y) / 2;
        const angle = Math.atan2(edge.target.y - edge.source.y, edge.target.x - edge.source.x);
        ctx.save();
        ctx.translate(midX, midY);
        ctx.rotate(angle);
        ctx.fillStyle = isHighlighted ? "#38bdf8" : "rgba(148, 163, 184, 0.55)";
        ctx.beginPath();
        ctx.moveTo(4, 0);
        ctx.lineTo(-4, -3);
        ctx.lineTo(-4, 3);
        ctx.closePath();
        ctx.fill();
        ctx.restore();
      });

      this.nodes.forEach(node => {
        const isHovered = this.hoveredNode === node;
        const isSelected = state.selectedNodeId === node.id;

        if (node.vulnCount > 0) {
          const pulse = (Math.sin(Date.now() / 320) + 1) * 0.5;
          const sevRank = getSeverityRank(node.maxSev);
          ctx.beginPath();
          ctx.arc(node.x, node.y, node.radius + 4 + pulse * 5, 0, Math.PI * 2);
          ctx.strokeStyle = sevRank >= 3
            ? `rgba(244, 63, 94, ${0.45 - pulse * 0.25})`
            : `rgba(245, 158, 11, ${0.45 - pulse * 0.25})`;
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        if (isHovered || isSelected) {
          ctx.beginPath();
          ctx.arc(node.x, node.y, node.radius + 7, 0, Math.PI * 2);
          ctx.fillStyle = isSelected ? "rgba(56, 189, 248, 0.25)" : "rgba(255, 255, 255, 0.12)";
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
        ctx.fillStyle = "#0f172a";
        ctx.fill();
        ctx.lineWidth = isSelected ? 3 : 2.2;
        ctx.strokeStyle = isSelected ? "#38bdf8" : node.color;
        ctx.stroke();

        this.drawDeviceGlyph(ctx, node);

        if (node.openCount > 0) {
          const bx = node.x + node.radius * 0.78;
          const by = node.y - node.radius * 0.78;
          ctx.beginPath();
          ctx.arc(bx, by, 8, 0, Math.PI * 2);
          ctx.fillStyle = "#10b981";
          ctx.fill();
          ctx.fillStyle = "#052e16";
          ctx.font = "bold 9px sans-serif";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(String(node.openCount), bx, by);
        }

        if (node.vulnCount > 0) {
          const vx = node.x - node.radius * 0.78;
          const vy = node.y - node.radius * 0.78;
          const sevRank = getSeverityRank(node.maxSev);
          ctx.beginPath();
          ctx.arc(vx, vy, 8, 0, Math.PI * 2);
          ctx.fillStyle = sevRank >= 3 ? "#f43f5e" : "#f59e0b";
          ctx.fill();
          ctx.fillStyle = "#ffffff";
          ctx.font = "bold 9px sans-serif";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(`!${node.vulnCount}`, vx, vy);
        }

        ctx.font = "600 11px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.textAlign = "center";
        ctx.textBaseline = "top";
        ctx.fillStyle = "#f1f5f9";
        ctx.fillText(node.ip, node.x, node.y + node.radius + 6);

        const subLabel = node.ptr || node.hostname;
        if (subLabel && subLabel !== node.ip) {
          ctx.font = "10px -apple-system, BlinkMacSystemFont, sans-serif";
          ctx.fillStyle = node.ptr ? "#7dd3fc" : "#94a3b8";
          ctx.fillText(subLabel, node.x, node.y + node.radius + 20);
        }
      });

      ctx.restore();
    }

    startLoop() {
      const tick = () => {
        if (state.activeTab === "tab-topology") {
          this.stepPhysics();
          this.render();
        }
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }

    bindEvents() {
      window.addEventListener("resize", () => this.resize());

      this.canvas.addEventListener("wheel", e => {
        e.preventDefault();
        const rect = this.canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;

        const zoomFactor = e.deltaY < 0 ? 1.12 : 0.89;
        const newZoom = Math.min(3.5, Math.max(0.25, this.camera.zoom * zoomFactor));

        this.camera.x = mx - (mx - this.camera.x) * (newZoom / this.camera.zoom);
        this.camera.y = my - (my - this.camera.y) * (newZoom / this.camera.zoom);
        this.camera.zoom = newZoom;
      }, { passive: false });

      this.canvas.addEventListener("mousedown", e => {
        const rect = this.canvas.getBoundingClientRect();
        const sx = e.clientX - rect.left;
        const sy = e.clientY - rect.top;
        this.lastPointer = { x: sx, y: sy };
        this.pointerDownPos = { x: sx, y: sy };

        const hit = this.findNodeAt(sx, sy);
        if (hit) {
          this.draggedNode = hit;
          this.alpha = Math.max(this.alpha, 0.35);
        } else {
          this.isPanning = true;
        }
      });

      window.addEventListener("mousemove", e => {
        const rect = this.canvas.getBoundingClientRect();
        const sx = e.clientX - rect.left;
        const sy = e.clientY - rect.top;

        if (this.draggedNode) {
          const worldPos = this.screenToWorld(sx, sy);
          this.draggedNode.x = worldPos.x;
          this.draggedNode.y = worldPos.y;
          this.draggedNode.vx = 0;
          this.draggedNode.vy = 0;
          this.tooltip.style.display = "none";
          return;
        }

        if (this.isPanning) {
          this.camera.x += sx - this.lastPointer.x;
          this.camera.y += sy - this.lastPointer.y;
          this.lastPointer = { x: sx, y: sy };
          this.tooltip.style.display = "none";
          return;
        }

        if (sx >= 0 && sy >= 0 && sx <= this.width && sy <= this.height) {
          const hit = this.findNodeAt(sx, sy);
          this.hoveredNode = hit;
          this.canvas.style.cursor = hit ? "pointer" : "grab";

          if (hit) {
            this.tooltip.style.display = "block";
            this.tooltip.style.left = `${Math.min(sx + 14, this.width - 250)}px`;
            this.tooltip.style.top = `${Math.min(sy + 14, this.height - 105)}px`;
            const vulnLine = hit.vulnCount > 0
              ? `<div style="color: #fda4af; font-weight: 600; margin-top: 2px;">${escapeHtml(t("graphAlertsTooltip", { count: hit.vulnCount, severity: hit.maxSev }))}</div>`
              : "";
            const devLabel = getDeviceTypeLabel(hit.deviceType);
            const devIcon = getDeviceIconEmoji(hit.deviceType);
            this.tooltip.innerHTML = `
              <strong style="color: var(--accent-cyan); font-family: var(--font-mono);">${escapeHtml(hit.ip)}</strong>
              <div style="color: #e2e8f0; font-size: 0.74rem; margin-top: 1px;">${devIcon} ${escapeHtml(devLabel)}</div>
              ${hit.ptr ? `<div style="color: #7dd3fc; font-size: 0.74rem;">PTR: ${escapeHtml(hit.ptr)}</div>` : (hit.hostname ? `<div style="color: var(--text-secondary);">${escapeHtml(hit.hostname)}</div>` : "")}
              ${vulnLine}
              <div style="margin-top: 3px; font-size: 0.72rem; color: var(--text-muted);">
                ${hit.type === "host" ? escapeHtml(t("graphOpenPortsTooltip", { count: hit.openCount })) : escapeHtml(t("graphInspectTooltip"))}
              </div>
            `;
          } else {
            this.tooltip.style.display = "none";
          }
        }
      });

      window.addEventListener("mouseup", e => {
        const rect = this.canvas.getBoundingClientRect();
        const sx = e.clientX - rect.left;
        const sy = e.clientY - rect.top;
        const distMoved = Math.hypot(sx - this.pointerDownPos.x, sy - this.pointerDownPos.y);

        if (this.draggedNode && distMoved < 5) {
          openHostDrawer(this.draggedNode);
        }

        this.draggedNode = null;
        this.isPanning = false;
      });
    }
  }

  const graphEngine = new TopologyGraphEngine(dom.canvas, dom.topologyContainer, dom.canvasTooltip);

  /* ======================================================================
     13. EVENTOS DE INTERFACE E CARREGAMENTO DE ARQUIVO
     ====================================================================== */
  function handleFileObject(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = ev => {
      try {
        parseNmapXML(ev.target.result, file.name);
      } catch (err) {
        showToast(`${t("diffErrorPrefix")}: ${err.message}`);
      }
    };
    reader.onerror = () => showToast(t("fileReadError"));
    reader.readAsText(file);
  }

  dom.btnSelectFile.addEventListener("click", () => dom.fileInput.click());
  dom.dropzone.addEventListener("click", () => dom.fileInput.click());
  dom.dropzone.addEventListener("keydown", e => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      dom.fileInput.click();
    }
  });

  dom.fileInput.addEventListener("change", e => {
    if (e.target.files && e.target.files[0]) {
      handleFileObject(e.target.files[0]);
      e.target.value = "";
    }
  });

  ["dragenter", "dragover"].forEach(evtName => {
    dom.dropzone.addEventListener(evtName, e => {
      e.preventDefault();
      e.stopPropagation();
      dom.dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach(evtName => {
    dom.dropzone.addEventListener(evtName, e => {
      e.preventDefault();
      e.stopPropagation();
      dom.dropzone.classList.remove("dragover");
    });
  });

  dom.dropzone.addEventListener("drop", e => {
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files[0]) {
      handleFileObject(files[0]);
    }
  });

  dom.btnLoadSample.addEventListener("click", () => {
    try {
      parseNmapXML(SAMPLE_NMAP_XML, "exemplo_rede_corporativa.xml");
    } catch (err) {
      showToast(t("sampleLoadError", { msg: err.message }));
    }
  });

  dom.tabBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-tab");
      state.activeTab = targetId;

      dom.tabBtns.forEach(b => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });

      dom.tabPanels.forEach(panel => {
        panel.classList.toggle("active", panel.id === targetId);
      });

      if (targetId === "tab-topology") {
        requestAnimationFrame(() => {
          graphEngine.resize();
          graphEngine.render();
        });
      }
    });
  });

  dom.btnToggleLang.addEventListener("click", () => {
    const nextLang = currentLang === "pt" ? "en" : "pt";
    applyLanguage(nextLang);
    showToast(t("langSwitched"));
  });

  dom.searchInput.addEventListener("input", e => {
    state.searchTerm = e.target.value;
    applyFiltersAndRender();
  });

  dom.btnFilterVulnOnly.addEventListener("click", () => {
    state.onlyVulnerable = !state.onlyVulnerable;
    dom.btnFilterVulnOnly.classList.toggle("active", state.onlyVulnerable);
    applyFiltersAndRender();
  });

  dom.portStateFilter.addEventListener("change", e => {
    state.portStateFilter = e.target.value;
    applyFiltersAndRender();
  });

  if (dom.btnClearFilters) {
    dom.btnClearFilters.addEventListener("click", () => {
      state.searchTerm = "";
      state.deviceTypeFilter = "all";
      state.severityFilter = "all";
      state.portStateFilter = "all";
      state.onlyVulnerable = false;

      dom.searchInput.value = "";
      dom.deviceTypeFilter.value = "all";
      dom.severityFilter.value = "all";
      dom.portStateFilter.value = "all";
      dom.btnFilterVulnOnly.classList.remove("active");

      applyFiltersAndRender();
    });
  }

  dom.btnToggleLayout.addEventListener("click", () => graphEngine.toggleLayout());
  dom.btnZoomIn.addEventListener("click", () => {
    graphEngine.camera.zoom = Math.min(3.5, graphEngine.camera.zoom * 1.2);
  });
  dom.btnZoomOut.addEventListener("click", () => {
    graphEngine.camera.zoom = Math.max(0.25, graphEngine.camera.zoom * 0.82);
  });
  dom.btnResetView.addEventListener("click", () => graphEngine.resetView());
  dom.btnExportPng.addEventListener("click", () => {
    graphEngine.render();
    const link = document.createElement("a");
    link.download = "nmap-topology.png";
    link.href = dom.canvas.toDataURL("image/png");
    link.click();
    showToast(t("pngExported"));
  });
  dom.btnCloseDrawer.addEventListener("click", closeHostDrawer);

  dom.deviceTypeFilter.addEventListener("change", e => {
    state.deviceTypeFilter = e.target.value;
    applyFiltersAndRender();
  });

  dom.severityFilter.addEventListener("change", e => {
    state.severityFilter = e.target.value;
    applyFiltersAndRender();
  });

  dom.btnSelectDiffBase.addEventListener("click", () => dom.diffBaseFileInput.click());
  dom.btnSelectDiffTarget.addEventListener("click", () => dom.diffTargetFileInput.click());

  dom.diffBaseFileInput.addEventListener("change", e => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = ev => {
      state.diffBaselineXml = ev.target.result;
      state.diffBaselineName = file.name;
      dom.diffBaseName.textContent = file.name;
    };
    reader.readAsText(file);
    e.target.value = "";
  });

  dom.diffTargetFileInput.addEventListener("change", e => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = ev => {
      state.diffTargetXml = ev.target.result;
      state.diffTargetName = file.name;
      dom.diffTargetName.textContent = file.name;
    };
    reader.readAsText(file);
    e.target.value = "";
  });

  dom.btnRunDiff.addEventListener("click", runScanComparison);

  dom.btnExpandAll.addEventListener("click", () => {
    dom.hostListContainer.querySelectorAll(".host-card").forEach(c => c.classList.add("expanded"));
  });
  dom.btnCollapseAll.addEventListener("click", () => {
    dom.hostListContainer.querySelectorAll(".host-card").forEach(c => c.classList.remove("expanded"));
  });
  dom.btnExportJSON.addEventListener("click", () => exportData("json"));
  dom.btnExportCSV.addEventListener("click", () => exportData("csv"));

  // Aplica o idioma salvo ao iniciar a página para sincronizar toda a interface
  applyLanguage(currentLang);
})();