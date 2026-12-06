// English, Portuguese (Brazil) and Spanish (Latin America) for the pages.
// English is the default; ?lang= or the visitor's earlier choice in the
// language menu switches to another. Static text is translated by matching an element's English
// content against the table below, so pages need no markup changes; text
// built in scripts goes through t(). The checker translates its own
// business text when asked with lang=; engineering findings stay in English.
(() => {
const LANGS = ["en", "pt", "es"];
const qp = new URLSearchParams(location.search).get("lang");
let lang = LANGS.includes(qp) ? qp : localStorage.getItem("pqlang");
if (LANGS.includes(qp)) localStorage.setItem("pqlang", qp);
if (!LANGS.includes(lang)) lang = "en";
window.LANG = lang;
// Dates and numbers follow the page language; English keeps the browser's own format.
window.LOCALE = {en: undefined, pt: "pt-BR", es: "es"}[lang];
document.documentElement.lang = {en: "en", pt: "pt-BR", es: "es"}[lang];

// [English, Portuguese, Spanish]
const T = [
// common
[`Post-quantum readiness`, `Prontidão pós-quântica`, `Preparación poscuántica`],
[`For business`, `Para empresas`, `Para empresas`],
[`For engineers`, `Para engenheiros`, `Para ingenieros`],
[`Benchmark competitors`, `Concorrentes`, `Competidores`],
[`Industry leaderboard`, `Ranking`, `Ranking`],
[`Methodology`, `Metodologia`, `Metodología`],
[`Free assessment`, `Avaliação gratuita`, `Evaluación gratuita`],
[`Compare`, `Comparar`, `Comparar`],
[`Leaderboard`, `Ranking`, `Ranking`],
[`Language`, `Idioma`, `Idioma`],
[`Built by <a href="https://mehmet.akcin.net">Mehmet Akcin</a>. Open source under <a href="https://github.com/mhmtkcn/pq">Apache 2.0</a>.`, `Criado por <a href="https://mehmet.akcin.net">Mehmet Akcin</a>. Código aberto sob a licença <a href="https://github.com/mhmtkcn/pq">Apache 2.0</a>.`, `Creado por <a href="https://mehmet.akcin.net">Mehmet Akcin</a>. Código abierto bajo la licencia <a href="https://github.com/mhmtkcn/pq">Apache 2.0</a>.`],
[`Results are cached for 5 minutes.`, `Os resultados ficam guardados por 5 minutos.`, `Los resultados se guardan durante 5 minutos.`],
[`Solving a small puzzle so we know you're not a bot…`, `Resolvendo um pequeno desafio para confirmar que você não é um robô…`, `Resolviendo un pequeño desafío para confirmar que no es un robot…`],
[`Something went wrong.`, `Algo deu errado.`, `Algo salió mal.`],
[`Ready`, `Pronto`, `Listo`],
[`Partly ready`, `Parcialmente pronto`, `Parcialmente listo`],
[`Not ready`, `Não pronto`, `No listo`],
[`Waiting on standards`, `Aguardando padrões`, `Esperando estándares`],
[`Not present`, `Não presente`, `No presente`],
[`Couldn't check`, `Não foi possível verificar`, `No se pudo verificar`],
[`Not reachable — skipped`, `Inacessível — ignorado`, `Inaccesible — omitido`],
[`Nothing to fix`, `Nada a corrigir`, `Nada que corregir`],
[`{a} of {b}`, `{a} de {b}`, `{a} de {b}`],
[`{ok} of {n} ready`, `{ok} de {n} prontos`, `{ok} de {n} listos`],
[`Deadlines`, `Prazos`, `Plazos`],
[`Regulations and frameworks`, `Regulamentações e normas`, `Regulaciones y marcos`],
[`Suppliers`, `Fornecedores`, `Proveedores`],
[`Owner:`, `Responsável:`, `Responsable:`],
[`Effort:`, `Esforço:`, `Esfuerzo:`],
[`✓ In line`, `✓ Em conformidade`, `✓ Cumple`],
[`! Needs attention`, `! Requer atenção`, `! Requiere atención`],
[`For context`, `Informativo`, `Informativo`],
[`✓ Post-quantum`, `✓ Pós-quântico`, `✓ Poscuántico`],
[`~ Partly`, `~ Parcial`, `~ Parcial`],
[`✕ Classical only`, `✕ Só clássico`, `✕ Solo clásico`],
[`… No PQ standard yet`, `… Ainda sem padrão PQ`, `… Aún sin estándar PQ`],
[`✓ On track`, `✓ Em dia`, `✓ Al día`],
[`On track`, `Em dia`, `Al día`],
[`Has a deadline`, `Com prazo definido`, `Con fecha límite`],
[`✕ Overdue`, `✕ Atrasado`, `✕ Vencido`],
[`Overdue`, `Atrasado`, `Vencido`],
// sectors and countries
[`Finance and banking`, `Finanças e bancos`, `Finanzas y banca`],
[`Insurance`, `Seguros`, `Seguros`],
[`Healthcare`, `Saúde`, `Salud`],
[`Government`, `Governo`, `Gobierno`],
[`Education and research`, `Educação e pesquisa`, `Educación e investigación`],
[`Retail and e-commerce`, `Varejo e e-commerce`, `Comercio minorista y e-commerce`],
[`Media and publishing`, `Mídia e editoras`, `Medios y editoriales`],
[`Technology and software`, `Tecnologia e software`, `Tecnología y software`],
[`Telecom and internet`, `Telecom e internet`, `Telecomunicaciones e internet`],
[`Travel and hospitality`, `Viagens e hotelaria`, `Viajes y hotelería`],
[`Other`, `Outros`, `Otros`],
[`Latin America`, `América Latina`, `América Latina`],
[`Brazil`, `Brasil`, `Brasil`], [`Mexico`, `México`, `México`], [`Colombia`, `Colômbia`, `Colombia`], [`Peru`, `Peru`, `Perú`],
[`Uruguay`, `Uruguai`, `Uruguay`], [`Ecuador`, `Equador`, `Ecuador`], [`Bolivia`, `Bolívia`, `Bolivia`], [`Paraguay`, `Paraguai`, `Paraguay`],
[`Panama`, `Panamá`, `Panamá`], [`Dominican Republic`, `República Dominicana`, `República Dominicana`], [`Nicaragua`, `Nicarágua`, `Nicaragua`],
[`Puerto Rico`, `Porto Rico`, `Puerto Rico`], [`Spain`, `Espanha`, `España`],

// home page
[`PQ Ready · Is your business ready for the quantum era?`, `PQ Ready · Sua empresa está pronta para a era quântica?`, `PQ Ready · ¿Su empresa está lista para la era cuántica?`],
[`<i></i>Free quantum risk assessment · 30 seconds · no sign-up`, `<i></i>Avaliação gratuita de risco quântico · 30 segundos · sem cadastro`, `<i></i>Evaluación gratuita de riesgo cuántico · 30 segundos · sin registro`],
[`Is your business ready for the quantum era?`, `Sua empresa está pronta para a era quântica?`, `¿Su empresa está lista para la era cuántica?`],
[`Is your TLS post-quantum yet?`, `Seu TLS já é pós-quântico?`, `¿Su TLS ya es poscuántico?`],
[`Enter your company's website. In about 30 seconds we assess the encryption that protects your customers, your email and your suppliers, then hand you a board-ready summary and a prioritised plan to close the gaps.`, `Digite o site da sua empresa. Em cerca de 30 segundos avaliamos a criptografia que protege seus clientes, seus e-mails e seus fornecedores, e entregamos um resumo pronto para a diretoria e um plano priorizado para fechar as lacunas.`, `Escriba el sitio web de su empresa. En unos 30 segundos evaluamos el cifrado que protege a sus clientes, su correo y sus proveedores, y le entregamos un resumen listo para presentar a la dirección y un plan priorizado para cerrar las brechas.`],
[`Enter a domain. We handshake with every web server behind it (IPv4 and IPv6, TCP and QUIC), subdomains from CT logs, MX hosts over STARTTLS and the third parties the homepage loads, then report the negotiated group, TLS floor, chain, CAA, HTTPS RR, ECH and DNSSEC, with config snippets for each gap.`, `Digite um domínio. Fazemos o handshake com cada servidor web por trás dele (IPv4 e IPv6, TCP e QUIC), os subdomínios dos logs de CT, os servidores MX via STARTTLS e os terceiros que a página inicial carrega, e mostramos o grupo negociado, a versão mínima de TLS, a cadeia, CAA, registro HTTPS, ECH e DNSSEC, com trechos de configuração para cada lacuna.`, `Escriba un dominio. Hacemos el handshake con cada servidor web detrás de él (IPv4 e IPv6, TCP y QUIC), los subdominios de los registros CT, los servidores MX por STARTTLS y los terceros que carga la página de inicio, y mostramos el grupo negociado, la versión mínima de TLS, la cadena, CAA, el registro HTTPS, ECH y DNSSEC, con fragmentos de configuración para cada brecha.`],
[`Your company's website`, `O site da sua empresa`, `El sitio web de su empresa`],
[`yourcompany.com`, `suaempresa.com.br`, `suempresa.com`],
[`See an example:`, `Veja um exemplo:`, `Vea un ejemplo:`],
[`Built on NIST FIPS 203 (ML-KEM)`, `Baseado no NIST FIPS 203 (ML-KEM)`, `Basado en NIST FIPS 203 (ML-KEM)`],
[`Mapped to NIST IR 8547, CNSA 2.0, EU PQC roadmap, PCI DSS, DORA, NIS2`, `Alinhado ao NIST IR 8547, CNSA 2.0, roteiro PQC da UE, PCI DSS, DORA e NIS2`, `Alineado con NIST IR 8547, CNSA 2.0, la hoja de ruta PQC de la UE, PCI DSS, DORA y NIS2`],
[`No sign-up, no tracking`, `Sem cadastro, sem rastreamento`, `Sin registro, sin rastreo`],
[`Open source`, `Código aberto`, `Código abierto`],
[`Options`, `Opções`, `Opciones`],
[`<b>Subdomains</b> from public certificate logs (login, API and VPN names first)`, `<b>Subdomínios</b> dos registros públicos de certificados (primeiro nomes de login, API e VPN)`, `<b>Subdominios</b> de los registros públicos de certificados (primero nombres de login, API y VPN)`],
[`<b>Third parties</b> the homepage loads: scripts, fonts, analytics, embeds`, `<b>Terceiros</b> que a página inicial carrega: scripts, fontes, analytics, conteúdo incorporado`, `<b>Terceros</b> que carga la página de inicio: scripts, fuentes, analítica, contenido incrustado`],
[`<b>More ports:</b> SSH, IMAP/POP3/submission, LDAPS, RDP, SIP, XMPP, MQTT, alternate HTTPS, DNS-over-TLS on name servers`, `<b>Mais portas:</b> SSH, IMAP/POP3/envio, LDAPS, RDP, SIP, XMPP, MQTT, HTTPS alternativo, DNS-over-TLS nos servidores de nomes`, `<b>Más puertos:</b> SSH, IMAP/POP3/envío, LDAPS, RDP, SIP, XMPP, MQTT, HTTPS alternativo, DNS-over-TLS en los servidores de nombres`],
[`NTS time server (optional)`, `Servidor de horário NTS (opcional)`, `Servidor de hora NTS (opcional)`],
[`DoT/DoH resolver (optional)`, `Resolvedor DoT/DoH (opcional)`, `Resolutor DoT/DoH (opcional)`],
[`Why this matters now`, `Por que isso importa agora`, `Por qué importa ahora`],
[`Quantum computers don't need to exist yet to put your data at risk. Encrypted traffic that is recorded today can be decrypted later.`, `Os computadores quânticos não precisam existir ainda para colocar seus dados em risco. O tráfego criptografado gravado hoje pode ser decifrado depois.`, `Las computadoras cuánticas no necesitan existir todavía para poner sus datos en riesgo. El tráfico cifrado que se graba hoy puede descifrarse después.`],
[`TODAY`, `HOJE`, `HOY`],
[`Traffic is recorded`, `O tráfego é gravado`, `El tráfico se graba`],
[`Anyone on the network path can copy encrypted logins, API calls and email in bulk. Storage is cheap.`, `Qualquer um no caminho da rede pode copiar em massa logins, chamadas de API e e-mails criptografados. Armazenar é barato.`, `Cualquiera en la ruta de red puede copiar en masa inicios de sesión, llamadas a APIs y correos cifrados. Almacenar es barato.`],
[`YEARS PASS`, `OS ANOS PASSAM`, `PASAN LOS AÑOS`],
[`It sits in storage`, `Fica armazenado`, `Queda almacenado`],
[`Medical records, contracts, credentials and trade secrets stay valuable for 10 to 30 years.`, `Prontuários médicos, contratos, credenciais e segredos comerciais continuam valiosos por 10 a 30 anos.`, `Historias clínicas, contratos, credenciales y secretos comerciales siguen siendo valiosos durante 10 a 30 años.`],
[`Q-DAY`, `DIA Q`, `DÍA Q`],
[`Classical keys break`, `As chaves clássicas são quebradas`, `Las claves clásicas se rompen`],
[`A large quantum computer breaks X25519, ECDHE and RSA. Only traffic that used <b>ML-KEM</b> key exchange stays private.`, `Um grande computador quântico quebra X25519, ECDHE e RSA. Só o tráfego que usou troca de chaves <b>ML-KEM</b> continua privado.`, `Una gran computadora cuántica rompe X25519, ECDHE y RSA. Solo el tráfico que usó intercambio de claves <b>ML-KEM</b> sigue siendo privado.`],
[`What we assess`, `O que avaliamos`, `Qué evaluamos`],
[`What we check`, `O que verificamos`, `Qué verificamos`],
[`Every test is an ordinary connection, the same as a customer's browser makes. Nothing to install, no access needed, and we never log in, send email or store your data.`, `Cada teste é uma conexão comum, igual à que o navegador de um cliente faz. Nada para instalar, nenhum acesso necessário, e nunca fazemos login, enviamos e-mails ou guardamos seus dados.`, `Cada prueba es una conexión común, igual a la que hace el navegador de un cliente. Nada que instalar, ningún acceso necesario, y nunca iniciamos sesión, enviamos correos ni guardamos sus datos.`],
[`Customer traffic`, `Tráfego dos clientes`, `Tráfico de clientes`],
[`Logins, payments and form data between your customers and your website, on every server behind it.`, `Logins, pagamentos e dados de formulários entre seus clientes e seu site, em cada servidor por trás dele.`, `Inicios de sesión, pagos y datos de formularios entre sus clientes y su sitio, en cada servidor detrás de él.`],
[`Email and invoices`, `E-mail e faturas`, `Correo y facturas`],
[`Whether email reaching your company (contracts, invoices, password resets) is protected, and whether that protection can be stripped.`, `Se os e-mails que chegam à sua empresa (contratos, faturas, redefinições de senha) estão protegidos, e se essa proteção pode ser removida.`, `Si el correo que llega a su empresa (contratos, facturas, restablecimientos de contraseña) está protegido, y si esa protección puede quitarse.`],
[`Logins, portals and APIs`, `Logins, portais e APIs`, `Inicios de sesión, portales y APIs`],
[`The sub-sites where sensitive traffic usually lives: customer portals, staff logins, VPNs and APIs.`, `Os subsites onde costuma estar o tráfego sensível: portais de clientes, logins de funcionários, VPNs e APIs.`, `Los subsitios donde suele estar el tráfico sensible: portales de clientes, accesos del personal, VPN y APIs.`],
[`Your CDN, email provider, DNS host and the outside services your homepage loads. Their readiness is your readiness.`, `Sua CDN, seu provedor de e-mail, seu provedor de DNS e os serviços externos que sua página inicial carrega. Se eles não estão prontos, você também não está.`, `Su CDN, su proveedor de correo, su proveedor de DNS y los servicios externos que carga su página de inicio. Si ellos no están listos, usted tampoco.`],
[`Regulatory deadlines`, `Prazos regulatórios`, `Plazos regulatorios`],
[`Where you stand against NIST, the EU roadmap, PCI DSS, DORA, NIS2 and CNSA 2.0, and how many years you have left.`, `Onde você está em relação ao NIST, ao roteiro da UE, PCI DSS, DORA, NIS2 e CNSA 2.0, e quantos anos ainda restam.`, `Dónde está frente a NIST, la hoja de ruta de la UE, PCI DSS, DORA, NIS2 y CNSA 2.0, y cuántos años le quedan.`],
[`Board-ready report`, `Relatório pronto para a diretoria`, `Informe listo para la dirección`],
[`A risk level in plain words, the top actions with owners and effort, a one-page PDF, and a benchmark against popular sites.`, `Um nível de risco em palavras simples, as principais ações com responsáveis e esforço, um PDF de uma página e uma comparação com sites populares.`, `Un nivel de riesgo en palabras simples, las acciones principales con responsables y esfuerzo, un PDF de una página y una comparación con sitios populares.`],
[`<span class="ic">✓</span>Ready: post-quantum key exchange is used`, `<span class="ic">✓</span>Pronto: usa troca de chaves pós-quântica`, `<span class="ic">✓</span>Listo: usa intercambio de claves poscuántico`],
[`<span class="ic">~</span>Partly ready: supported, but not always used`, `<span class="ic">~</span>Parcialmente pronto: suportada, mas nem sempre usada`, `<span class="ic">~</span>Parcialmente listo: admitido, pero no siempre usado`],
[`<span class="ic">✕</span>Not ready: classical only`, `<span class="ic">✕</span>Não pronto: só clássica`, `<span class="ic">✕</span>No listo: solo clásico`],
[`<span class="ic">…</span>Waiting on standards`, `<span class="ic">…</span>Aguardando padrões`, `<span class="ic">…</span>Esperando estándares`],
[`Assess my business`, `Avaliar minha empresa`, `Evaluar mi empresa`],
[`Run scan`, `Verificar`, `Verificar`],
[`Assessing…`, `Avaliando…`, `Evaluando…`],
[`Scanning…`, `Verificando…`, `Verificando…`],
[`The checker didn't answer. Try again.`, `O verificador não respondeu. Tente novamente.`, `El verificador no respondió. Intente de nuevo.`],
[`<b>{n}</b> assessments run so far, covering <b>{d}</b> organisations`, `<b>{n}</b> avaliações feitas até agora, de <b>{d}</b> organizações`, `<b>{n}</b> evaluaciones realizadas hasta ahora, de <b>{d}</b> organizaciones`],
// progress board
[`Assessing {d}`, `Avaliando {d}`, `Evaluando {d}`],
[`All of these run in parallel. Most assessments finish in 10 to 30 seconds.`, `Tudo isso roda em paralelo. A maioria das avaliações termina em 10 a 30 segundos.`, `Todo esto se ejecuta en paralelo. La mayoría de las evaluaciones termina en 10 a 30 segundos.`],
[`Every server address`, `Cada endereço de servidor`, `Cada dirección de servidor`],
[`RSA key exchange`, `Troca de chaves RSA`, `Intercambio de claves RSA`],
[`Subdomains from CT logs`, `Subdomínios dos logs de CT`, `Subdominios de los registros CT`],
[`Mail servers (MX)`, `Servidores de e-mail (MX)`, `Servidores de correo (MX)`],
[`MTA-STS and DANE`, `MTA-STS e DANE`, `MTA-STS y DANE`],
[`Third-party hosts`, `Hosts de terceiros`, `Hosts de terceros`],
[`Certificate chains`, `Cadeias de certificados`, `Cadenas de certificados`],
[`CAA, HTTPS record, ECH`, `CAA, registro HTTPS, ECH`, `CAA, registro HTTPS, ECH`],
[`SSH (port 22)`, `SSH (porta 22)`, `SSH (puerto 22)`],
[`Name servers (DoT)`, `Servidores de nomes (DoT)`, `Servidores de nombres (DoT)`],
[`NTS time server`, `Servidor de horário NTS`, `Servidor de hora NTS`],
[`DNS resolver`, `Resolvedor DNS`, `Resolutor DNS`],
// results
[`Executive summary`, `Resumo executivo`, `Resumen ejecutivo`],
[`Engineering detail`, `Detalhes técnicos`, `Detalle técnico`],
[`One-page report (PDF)`, `Relatório de uma página (PDF)`, `Informe de una página (PDF)`],
[`out of 100`, `de 100`, `de 100`],
[`The grade reflects the weighted score; the verdict flags any connection still on classical key exchange.`, `A nota reflete a pontuação ponderada; o veredito aponta qualquer conexão que ainda use troca de chaves clássica.`, `La calificación refleja la puntuación ponderada; el veredicto señala cualquier conexión que todavía use intercambio de claves clásico.`],
[`{r} of {total} connections use post-quantum key exchange`, `{r} de {total} conexões usam troca de chaves pós-quântica`, `{r} de {total} conexiones usan intercambio de claves poscuántico`],
[`{p} support it but don't use it by default`, `{p} suportam, mas não usam por padrão`, `{p} lo admiten, pero no lo usan por defecto`],
[`Checked {when}`, `Verificado em {when}`, `Verificado el {when}`],
[`saved result, {ago}`, `resultado salvo, {ago}`, `resultado guardado, {ago}`],
[`just now`, `agora mesmo`, `hace un momento`],
[`{n} min ago`, `há {n} min`, `hace {n} min`],
[`Share this assessment`, `Compartilhar esta avaliação`, `Compartir esta evaluación`],
[`Re-assess`, `Reavaliar`, `Reevaluar`],
[`Link copied ✓`, `Link copiado ✓`, `Enlace copiado ✓`],
[`New check in {t}`, `Nova verificação em {t}`, `Nueva verificación en {t}`],
[`Results are saved for 5 minutes so repeat checks don't load the servers being tested.`, `Os resultados ficam salvos por 5 minutos para que verificações repetidas não sobrecarreguem os servidores testados.`, `Los resultados se guardan 5 minutos para que las verificaciones repetidas no sobrecarguen los servidores probados.`],
[`Counts toward score, not verdict`, `Conta na pontuação, não no veredito`, `Cuenta para la puntuación, no para el veredicto`],
[`For information only`, `Apenas informativo`, `Solo informativo`],
[`Signed ✓ — with weaknesses to fix`, `Assinado ✓ — com pontos fracos a corrigir`, `Firmado ✓ — con debilidades por corregir`],
[`Signed ✓ — best available today`, `Assinado ✓ — o melhor disponível hoje`, `Firmado ✓ — lo mejor disponible hoy`],
[`Not signed`, `Não assinado`, `Sin firmar`],
[`{n} skipped`, `{n} ignorados`, `{n} omitidos`],
[`on`, `ativado`, `activado`],
[`Downgrade protection`, `Criptografia obrigatória`, `Cifrado obligatorio`],
[`↑ {n} since {d}`, `↑ {n} desde {d}`, `↑ {n} desde el {d}`],
[`↓ {n} since {d}`, `↓ {n} desde {d}`, `↓ {n} desde el {d}`],
[`No change since {d}`, `Sem mudança desde {d}`, `Sin cambios desde el {d}`],
[`{n} checks`, `{n} verificações`, `{n} verificaciones`],
[`testing only`, `só em teste`, `solo en prueba`],
[`off`, `desativado`, `desactivado`],
[`What your business uses today, lined up against the published cut-off dates.`, `O que sua empresa usa hoje, comparado com as datas-limite publicadas.`, `Lo que su empresa usa hoy, frente a las fechas límite publicadas.`],
[`this year`, `este ano`, `este año`],
[`1 year left`, `falta 1 ano`, `queda 1 año`],
[`{n} years left`, `faltam {n} anos`, `quedan {n} años`],
[`Quantum risk`, `Risco quântico`, `Riesgo cuántico`],
[`Readiness score`, `Pontuação de prontidão`, `Puntuación de preparación`],
[`connections already post-quantum`, `conexões já pós-quânticas`, `conexiones ya poscuánticas`],
[`after the fix below`, `após a correção abaixo`, `después de la corrección de abajo`],
[`after the fixes below`, `após as correções abaixo`, `después de las correcciones de abajo`],
[`Top action`, `Ação prioritária`, `Acción prioritaria`],
[`Top {n} actions`, `As {n} ações prioritárias`, `Las {n} acciones prioritarias`],
[`Switch to <a href="#" data-v="tech">Engineering detail</a> for config snippets and every finding.`, `Mude para <a href="#" data-v="tech">Detalhes técnicos</a> para ver trechos de configuração e todas as constatações (em inglês).`, `Cambie a <a href="#" data-v="tech">Detalle técnico</a> para ver fragmentos de configuración y todos los hallazgos (en inglés).`],
[`Copy as ticket`, `Copiar como chamado`, `Copiar como ticket`],
[`Copied ✓`, `Copiado ✓`, `Copiado ✓`],
[`How these findings relate to rules your auditors and customers may ask about.`, `Como estas constatações se relacionam com regras sobre as quais auditores e clientes podem perguntar.`, `Cómo se relacionan estos hallazgos con las reglas por las que pueden preguntar sus auditores y clientes.`],
[`Framework`, `Norma`, `Marco`],
[`Status`, `Situação`, `Estado`],
[`What it asks · what we found`, `O que exige · o que encontramos`, `Qué exige · qué encontramos`],
[`i For context`, `i Informativo`, `i Informativo`],
[`Guidance only, based on public, external checks. Not legal advice or a compliance certification.`, `Apenas orientação, com base em verificações externas e públicas. Não é aconselhamento jurídico nem certificação de conformidade.`, `Solo orientación, basada en verificaciones externas y públicas. No es asesoría legal ni una certificación de cumplimiento.`],
[`Your suppliers`, `Seus fornecedores`, `Sus proveedores`],
[`Companies that run encryption on your behalf. Their readiness is your readiness; ask the ones that aren't ready for a date.`, `Empresas que operam criptografia em seu nome. Se elas não estão prontas, você também não está: peça uma data às que ainda faltam.`, `Empresas que operan cifrado en su nombre. Si ellas no están listas, usted tampoco: pida una fecha a las que faltan.`],
[`Supplier`, `Fornecedor`, `Proveedor`],
[`Role`, `Função`, `Función`],
// data-lifetime calculator
[`General business`, `Empresas em geral`, `Empresa en general`],
[`Legal`, `Jurídico`, `Legal`],
[`Government and defense`, `Governo e defesa`, `Gobierno y defensa`],
[`R&D and trade secrets`, `P&D e segredos comerciais`, `I+D y secretos comerciales`],
[`How long does your data need to stay secret?`, `Por quanto tempo seus dados precisam continuar secretos?`, `¿Cuánto tiempo deben seguir secretos sus datos?`],
[`Mosca's rule of thumb: if the years your data must stay confidential plus the years you need to migrate add up to more than the years until a quantum computer can break today's encryption, data you send now is already at risk.`, `Regra prática de Mosca: se os anos em que seus dados precisam continuar confidenciais mais os anos necessários para migrar somam mais do que os anos até um computador quântico quebrar a criptografia atual, os dados que você envia agora já estão em risco.`, `Regla práctica de Mosca: si los años que sus datos deben seguir confidenciales más los años que necesita para migrar suman más que los años hasta que una computadora cuántica pueda romper el cifrado actual, los datos que envía ahora ya están en riesgo.`],
[`Industry`, `Setor`, `Sector`],
[`Data must stay secret`, `Tempo que os dados devem ficar em sigilo:`, `Tiempo que los datos deben seguir en secreto:`],
[`Time to finish migrating`, `Tempo para concluir a migração`, `Tiempo para terminar la migración`],
[`Quantum computer could break it by`, `Ano em que um computador quântico poderia quebrar a criptografia`, `Año en que una computadora cuántica podría romper el cifrado`],
[`2030 (early estimate)`, `2030 (cenário mais próximo)`, `2030 (escenario más cercano)`],
[`2035 (NIST's planning date)`, `2035 (data de planejamento do NIST)`, `2035 (fecha de planificación del NIST)`],
[`2040 (late estimate)`, `2040 (cenário mais distante)`, `2040 (escenario más lejano)`],
[`Migrating (y)`, `Migração (y)`, `Migración (y)`],
[`Data must stay secret (x)`, `Sigilo dos dados (x)`, `Secreto de los datos (x)`],
[`Quantum estimate (z)`, `Estimativa quântica (z)`, `Estimación cuántica (z)`],
[`Quantum estimate: {year} (z = {z} years)`, `Estimativa quântica: {year} (z = {z} anos)`, `Estimación cuántica: {year} (z = {z} años)`],
[`{n} year`, `{n} ano`, `{n} año`],
[`{n} years`, `{n} anos`, `{n} años`],
[`Migrating`, `Migração`, `Migración`],
[`Data stays sensitive`, `Dados ainda sigilosos`, `Datos aún confidenciales`],
[`<b>At risk.</b> Data sent before your migration finishes must stay secret until about {end}, roughly {gap} past {zyear}. Anything recorded today could be read in that window: start with key exchange, the item at the top of the fix list.`, `<b>Em risco.</b> Os dados enviados antes do fim da sua migração precisam continuar secretos até cerca de {end}, aproximadamente {gap} depois de {zyear}. Qualquer coisa gravada hoje poderia ser lida nesse intervalo: comece pela troca de chaves, o primeiro item da lista de correções.`, `<b>En riesgo.</b> Los datos enviados antes de que termine su migración deben seguir secretos hasta aproximadamente {end}, unos {gap} después de {zyear}. Todo lo que se grabe hoy podría leerse en ese intervalo: empiece por el intercambio de claves, el primer elemento de la lista de correcciones.`],
[`<b>On track by this estimate</b>, with about {spare} to spare. Keep the margin: plans slip, and estimates for quantum computers keep moving earlier.`, `<b>Dentro do prazo por esta estimativa</b>, com cerca de {spare} de folga. Mantenha a margem: planos atrasam, e as estimativas para computadores quânticos continuam ficando mais próximas.`, `<b>A tiempo según esta estimación</b>, con unos {spare} de margen. Mantenga el margen: los planes se retrasan y las estimaciones para las computadoras cuánticas siguen adelantándose.`],
[`A planning aid, not a forecast: no one knows when such a machine will exist. NIST IR 8547 deprecates classical key exchange after 2030 and disallows it after 2035. The migration default comes from this domain's risk level.`, `Uma ajuda para planejamento, não uma previsão: ninguém sabe quando essa máquina vai existir. O NIST IR 8547 descontinua a troca de chaves clássica após 2030 e a proíbe após 2035. O valor padrão de migração vem do nível de risco deste domínio.`, `Una ayuda para planificar, no un pronóstico: nadie sabe cuándo existirá una máquina así. NIST IR 8547 declara obsoleto el intercambio de claves clásico después de 2030 y lo prohíbe después de 2035. El valor predeterminado de migración viene del nivel de riesgo de este dominio.`],
// benchmark
[`Benchmark`, `Como você se compara`, `Cómo se compara`],
[`All industries`, `Todos os setores`, `Todos los sectores`],
[`Worldwide`, `Todos os países`, `Todos los países`],
[`popular sites`, `sites populares`, `sitios populares`],
[`sites ({scope})`, `sites ({scope})`, `sitios ({scope})`],
[`Top {n}%`, `Entre os {n}% melhores`, `Entre el {n}% mejor`],
[`of {sites} {peers}`, `de {sites} {peers}`, `de {sites} {peers}`],
[`We think {domain} is in <b>{sector}</b>; pick another sector above if not.`, `Achamos que {domain} é do setor <b>{sector}</b>; se não for, escolha outro acima.`, `Creemos que {domain} pertenece al sector <b>{sector}</b>; si no, elija otro arriba.`],
[`Compared with the most popular sites on the web plus Latin American organisations, scanned every week.`, `Comparado com os sites mais populares da web e organizações da América Latina, verificados toda semana.`, `Comparado con los sitios más populares de la web y organizaciones de América Latina, revisados cada semana.`],
[`you score higher than {p}% of {sites} {peers}`, `você pontua mais que {p}% de {sites} {peers}`, `su puntuación supera al {p}% de {sites} {peers}`],
[`typical (median) score; top quarter starts at {q}`, `pontuação típica (mediana); o quartil superior começa em {q}`, `puntuación típica (mediana); el cuartil superior empieza en {q}`],
[`of them protect their website with post-quantum encryption. Yours does too.`, `deles protegem o site com criptografia pós-quântica. O seu também.`, `de ellos protegen su sitio con cifrado poscuántico. El suyo también.`],
[`of them protect their website with post-quantum encryption. Yours doesn't yet.`, `deles protegem o site com criptografia pós-quântica. O seu ainda não.`, `de ellos protegen su sitio con cifrado poscuántico. El suyo todavía no.`],
[`By industry`, `Por setor`, `Por sector`],
[`By country`, `Por país`, `Por país`],
[`Your score: {s}`, `Sua pontuação: {s}`, `Su puntuación: {s}`],
[`Bars show the typical score; the line marks yours ({s}). Sectors are a best guess from each site's homepage, countries come from the domain or our list of Latin American organisations; {source}, {generated}.`, `As barras mostram a pontuação típica; a linha marca a sua ({s}). Os setores são uma estimativa a partir da página inicial de cada site, e os países vêm do domínio ou da nossa lista de organizações latino-americanas; {source}, {generated}.`, `Las barras muestran la puntuación típica; la línea marca la suya ({s}). Los sectores son una estimación a partir de la página de inicio de cada sitio, y los países salen del dominio o de nuestra lista de organizaciones latinoamericanas; {source}, {generated}.`],
// tickets
[`[Post-quantum]`, `[Pós-quântico]`, `[Poscuántico]`],
[`Domain`, `Domínio`, `Dominio`],
[`Owner`, `Responsável`, `Responsable`],
[`Effort`, `Esforço`, `Esfuerzo`],
[`Score impact`, `Impacto na pontuação`, `Impacto en la puntuación`],
[`+{p} points (now {s}/100)`, `+{p} pontos (agora {s}/100)`, `+{p} puntos (ahora {s}/100)`],
[`What to do`, `O que fazer`, `Qué hacer`],
[`Affected`, `Afetados`, `Afectados`],
[`Done when`, `Concluído quando`, `Se da por resuelto cuando`],
[`A new check at {url} no longer lists this fix.`, `Uma nova verificação em {url} não lista mais esta correção.`, `Una nueva verificación en {url} ya no muestra esta corrección.`],

// one-page report
[`Post-quantum readiness report · PQ Ready`, `Relatório de prontidão pós-quântica · PQ Ready`, `Informe de preparación poscuántica · PQ Ready`],
[`← Back to the full results`, `← Voltar aos resultados completos`, `← Volver a los resultados completos`],
[`Save as PDF / Print`, `Salvar como PDF / Imprimir`, `Guardar como PDF / Imprimir`],
[`Loading the report…`, `Carregando o relatório…`, `Cargando el informe…`],
[`Post-quantum readiness report`, `Relatório de prontidão pós-quântica`, `Informe de preparación poscuántica`],
[`Post-quantum ready`, `Preparado para a era pós-quântica`, `Preparado para la era poscuántica`],
[`{pq} of {all} tested connections use post-quantum key exchange`, `{pq} de {all} conexões testadas usam troca de chaves pós-quântica`, `{pq} de {all} conexiones probadas usan intercambio de claves poscuántico`],
[`out of 100 · grade {g}`, `de 100 · nota {g}`, `de 100 · calificación {g}`],
[`{risk} risk`, `Risco {risk}`, `Riesgo {risk}`],
[`Fixing the item below raises the score to <b>{v}/100 ({g})</b>.`, `Corrigir o item abaixo eleva a pontuação para <b>{v}/100 ({g})</b>.`, `Corregir el elemento de abajo eleva la puntuación a <b>{v}/100 ({g})</b>.`],
[`Fixing the {n} items below raises the score to <b>{v}/100 ({g})</b>.`, `Corrigir os {n} itens abaixo eleva a pontuação para <b>{v}/100 ({g})</b>.`, `Corregir los {n} elementos de abajo eleva la puntuación a <b>{v}/100 ({g})</b>.`],
[`Recommended actions`, `Ações recomendadas`, `Acciones recomendadas`],
[`External, non-intrusive checks of public services only (TLS and DNS handshakes). Guidance, not legal advice or certification. Method: {url}`, `Somente verificações externas e não intrusivas de serviços públicos (handshakes TLS e DNS). Orientação, não aconselhamento jurídico nem certificação. Método: {url}`, `Solo verificaciones externas y no intrusivas de servicios públicos (handshakes TLS y DNS). Orientación, no asesoría legal ni certificación. Método: {url}`],
[`No domain given. Run a check first, then open the report from the results.`, `Nenhum domínio informado. Faça uma verificação primeiro e abra o relatório a partir dos resultados.`, `No se indicó un dominio. Haga una verificación primero y abra el informe desde los resultados.`],
[`{d} · post-quantum readiness report`, `{d} · relatório de prontidão pós-quântica`, `{d} · informe de preparación poscuántica`],

// compare
[`Compare domains · PQ Ready`, `Comparar empresas · PQ Ready`, `Comparar empresas · PQ Ready`],
[`Benchmark against your competitors`, `Compare-se com seus concorrentes`, `Compárese con sus competidores`],
[`See how your business stacks up: up to four companies side by side, or your own before and after a change. Enter each company's website; recent results load instantly.`, `Veja como sua empresa se compara: até quatro empresas lado a lado, ou a sua antes e depois de uma mudança. Digite o site de cada empresa; resultados recentes carregam na hora.`, `Vea cómo se compara su empresa: hasta cuatro empresas lado a lado, o la suya antes y después de un cambio. Escriba el sitio de cada empresa; los resultados recientes cargan al instante.`],
[`competitor.com`, `concorrente.com.br`, `competidor.com`],
[`optional`, `opcional`, `opcional`],
[`Your company`, `Sua empresa`, `Su empresa`],
[`Score`, `Pontuação`, `Puntuación`],
[`Verdict`, `Veredito`, `Veredicto`],
[`Website key exchange`, `Troca de chaves do site`, `Intercambio de claves del sitio`],
[`Subdomains`, `Subdomínios`, `Subdominios`],
[`Email key exchange`, `Troca de chaves do e-mail`, `Intercambio de claves del correo`],
[`Email downgrade protection`, `E-mail: criptografia obrigatória`, `Correo: cifrado obligatorio`],
[`Top fix`, `Correção prioritária`, `Corrección prioritaria`],
[`Post-quantum`, `Pós-quântico`, `Poscuántico`],
[`Not advertised`, `Não anunciado`, `No anunciado`],
[`On`, `Ativado`, `Activado`],
[`Testing only`, `Só em teste`, `Solo en prueba`],
[`Off`, `Desativado`, `Desactivado`],
[`Set`, `Definido`, `Configurado`],
[`Signed`, `Assinado`, `Firmado`],
[`Published`, `Publicado`, `Publicado`],
[`Not published`, `Não publicado`, `No publicado`],
[`Advertised`, `Anunciado`, `Anunciado`],
[`No`, `Não`, `No`],
[`Accepted`, `Aceito`, `Aceptado`],
[`Refused`, `Recusado`, `Rechazado`],
[`Checking {d} ({i} of {n})… most take 10 to 30 seconds.`, `Verificando {d} ({i} de {n})… a maioria leva de 10 a 30 segundos.`, `Verificando {d} ({i} de {n})… la mayoría tarda de 10 a 30 segundos.`],
[`Enter at least two companies.`, `Informe pelo menos duas empresas.`, `Escriba al menos dos empresas.`],

// leaderboard
[`How post-quantum ready is the web? · PQ Ready leaderboard`, `A web está pronta para a era pós-quântica? · Ranking PQ Ready`, `¿Está la web preparada para la era poscuántica? · Ranking PQ Ready`],
[`How post-quantum ready is the web?`, `A web está pronta para a era pós-quântica?`, `¿Está la web preparada para la era poscuántica?`],
[`Every week we run the standard check (website, email and DNS) on the most popular sites from the <a href="https://tranco-list.eu">Tranco</a> research ranking, plus a sample of banks, insurers, hospitals and Latin American organisations, a few at a time. Names without a website, such as CDN and API hosts, are left out.`, `Toda semana fazemos a verificação padrão (site, e-mail e DNS) nos sites mais populares do ranking de pesquisa <a href="https://tranco-list.eu">Tranco</a>, além de uma amostra de bancos, seguradoras, hospitais e organizações da América Latina, alguns de cada vez. Nomes sem site, como hosts de CDN e de API, ficam de fora.`, `Cada semana hacemos la verificación estándar (sitio, correo y DNS) en los sitios más populares del ranking de investigación <a href="https://tranco-list.eu">Tranco</a>, más una muestra de bancos, aseguradoras, hospitales y organizaciones de América Latina, unos pocos a la vez. Los nombres sin sitio web, como hosts de CDN y de API, quedan fuera.`],
[`Loading…`, `Carregando…`, `Cargando…`],
[`of {t} sites protect their website with ML-KEM`, `de {t} sites protegem o site com ML-KEM`, `de {t} sitios protegen su sitio con ML-KEM`],
[`are fully ready: every tested connection post-quantum`, `estão totalmente prontos: todas as conexões testadas já têm proteção pós-quântica`, `están totalmente listos: todas las conexiones probadas ya tienen protección poscuántica`],
[`of {n} sites with email get post-quantum inbound mail`, `de {n} sites com e-mail recebem e-mails com criptografia pós-quântica`, `de {n} sitios con correo reciben correo con cifrado poscuántico`],
[`last scan · {src}`, `última verificação · {src}`, `última verificación · {src}`],
[`Grades`, `Notas`, `Calificaciones`],
[`Sectors are a best guess from each site's homepage. Only sectors with at least 8 sites are shown.`, `Os setores são uma estimativa a partir da página inicial de cada site. Só aparecem setores com pelo menos 8 sites.`, `Los sectores son una estimación a partir de la página de inicio de cada sitio. Solo se muestran sectores con al menos 8 sitios.`],
[`Latin America by country`, `América Latina por país`, `América Latina por país`],
[`Countries come from the domain (.br, .mx…) or our list of Latin American organisations. Only countries with at least 8 sites are shown.`, `Os países vêm do domínio (.br, .mx…) ou da nossa lista de organizações latino-americanas. Só aparecem países com pelo menos 8 sites.`, `Los países salen del dominio (.br, .mx…) o de nuestra lista de organizaciones latinoamericanas. Solo se muestran países con al menos 8 sitios.`],
[`Latin America (all)`, `América Latina (total)`, `América Latina (total)`],
[`Country`, `País`, `País`],
[`Sector`, `Setor`, `Sector`],
[`Sites`, `Sites`, `Sitios`],
[`Typical score`, `Pontuação típica`, `Puntuación típica`],
[`Website post-quantum`, `Site pós-quântico`, `Sitio poscuántico`],
[`Fully ready`, `Totalmente prontos`, `Totalmente listos`],
[`Find a site`, `Encontrar um site`, `Buscar un sitio`],
[`All sites`, `Todos os sites`, `Todos los sitios`],
[`Grade A or A+`, `Nota A ou A+`, `Calificación A o A+`],
[`Grade F`, `Nota F`, `Calificación F`],
[`All sectors`, `Todos os setores`, `Todos los sectores`],
[`All regions`, `Todas as regiões`, `Todas las regiones`],
[`Site`, `Site`, `Sitio`],
[`Website`, `Site`, `Sitio web`],
[`Email`, `E-mail`, `Correo`],
[`Show more`, `Mostrar mais`, `Mostrar más`],
[`Popularity #{r}`, `Popularidade nº {r}`, `Popularidad n.º {r}`],
[`Industry sample`, `Amostra setorial`, `Muestra sectorial`],
[`No mail`, `Sem e-mail`, `Sin correo`],
[`Couldn't load the leaderboard.`, `Não foi possível carregar o ranking.`, `No se pudo cargar el ranking.`],

// methodology
[`Methodology and FAQ · PQ Ready`, `Metodologia e perguntas frequentes · PQ Ready`, `Metodología y preguntas frecuentes · PQ Ready`],
[`Methodology and FAQ`, `Metodologia e perguntas frequentes`, `Metodología y preguntas frecuentes`],
[`PQ Ready tells you how much of your business's encrypted traffic is protected against quantum computers, in language you can take to a board meeting and with fixes your engineers can apply the same day.`, `O PQ Ready mostra quanto do tráfego criptografado da sua empresa está protegido contra computadores quânticos, em uma linguagem que você pode levar à diretoria e com correções que sua equipe técnica pode aplicar no mesmo dia.`, `PQ Ready le muestra qué parte del tráfico cifrado de su empresa está protegida contra las computadoras cuánticas, en un lenguaje que puede presentar a la dirección y con correcciones que sus ingenieros pueden aplicar el mismo día.`],
[`The risk in one paragraph`, `O risco em um parágrafo`, `El riesgo en un párrafo`],
[`Encrypted traffic can be recorded today and stored. Once a large enough quantum computer exists, the classical key exchange that protected it (X25519, ECDHE, RSA) can be broken and the recording read. This is called <b>harvest now, decrypt later</b>. The defence is post-quantum key exchange, <b>ML-KEM</b>, standardised by NIST in August 2024 as FIPS 203. All major browsers already use it in a hybrid with X25519. What matters is whether <i>your</i> servers do.`, `O tráfego criptografado pode ser gravado e armazenado hoje. Quando existir um computador quântico grande o suficiente, a troca de chaves clássica que o protegeu (X25519, ECDHE, RSA) poderá ser quebrada e a gravação, lida. Isso é conhecido como <b>gravar agora, decifrar depois</b> (harvest now, decrypt later). A defesa é a troca de chaves pós-quântica, <b>ML-KEM</b>, padronizada pelo NIST em agosto de 2024 como FIPS 203. Todos os principais navegadores já a usam em modo híbrido com X25519. O que importa é se os <i>seus</i> servidores também usam.`, `El tráfico cifrado puede grabarse y almacenarse hoy. Cuando exista una computadora cuántica lo bastante grande, el intercambio de claves clásico que lo protegió (X25519, ECDHE, RSA) podrá romperse y la grabación, leerse. Esto se conoce como <b>grabar ahora, descifrar después</b> (harvest now, decrypt later). La defensa es el intercambio de claves poscuántico, <b>ML-KEM</b>, estandarizado por el NIST en agosto de 2024 como FIPS 203. Todos los navegadores principales ya lo usan en modo híbrido con X25519. Lo que importa es si <i>sus</i> servidores también lo hacen.`],
[`What we test`, `O que testamos`, `Qué probamos`],
[`Every test is an ordinary connection or DNS lookup, the same as a browser or mail server makes. We never log in, send email, or try anything a normal visitor wouldn't.`, `Cada teste é uma conexão ou consulta DNS comum, igual às que um navegador ou servidor de e-mail faz. Nunca fazemos login, enviamos e-mails ou tentamos algo que um visitante normal não faria.`, `Cada prueba es una conexión o consulta DNS común, igual a las que hace un navegador o un servidor de correo. Nunca iniciamos sesión, enviamos correos ni intentamos nada que un visitante normal no haría.`],
[`<b>Website:</b> a TLS 1.3 handshake offering hybrid X25519MLKEM768 the way Chrome does, then a second one offering only ML-KEM, to tell "supported" from "preferred". Each IPv4 and IPv6 address is tested separately.`, `<b>Site:</b> um handshake TLS 1.3 oferecendo o híbrido X25519MLKEM768 como o Chrome faz, e depois outro oferecendo só ML-KEM, para distinguir "suportado" de "preferido". Cada endereço IPv4 e IPv6 é testado separadamente.`, `<b>Sitio web:</b> un handshake TLS 1.3 que ofrece el híbrido X25519MLKEM768 como lo hace Chrome, y luego otro que ofrece solo ML-KEM, para distinguir "admitido" de "preferido". Cada dirección IPv4 e IPv6 se prueba por separado.`],
[`<b>HTTP/3:</b> a real QUIC handshake, since CDNs often run a different TLS stack for it.`, `<b>HTTP/3:</b> um handshake QUIC real, já que as CDNs costumam usar outra pilha TLS para ele.`, `<b>HTTP/3:</b> un handshake QUIC real, ya que las CDN suelen usar otra pila TLS para él.`],
[`<b>Subdomains</b> from public Certificate Transparency logs, with login, API and VPN names first. Names that no longer resolve are skipped, not counted against you.`, `<b>Subdomínios</b> dos logs públicos de Certificate Transparency, primeiro os nomes de login, API e VPN. Nomes que não resolvem mais são ignorados, não contam contra você.`, `<b>Subdominios</b> de los registros públicos de Certificate Transparency, primero los nombres de login, API y VPN. Los nombres que ya no resuelven se omiten, no cuentan en su contra.`],
[`<b>Email:</b> STARTTLS on each MX server, plus MTA-STS, DANE and TLS-RPT.`, `<b>E-mail:</b> STARTTLS em cada servidor MX, além de MTA-STS, DANE e TLS-RPT.`, `<b>Correo:</b> STARTTLS en cada servidor MX, además de MTA-STS, DANE y TLS-RPT.`],
[`<b>Third parties</b> the homepage loads (scripts, fonts, analytics), because they run in your visitors' browsers.`, `<b>Terceiros</b> que a página inicial carrega (scripts, fontes, analytics), porque rodam no navegador dos seus visitantes.`, `<b>Terceros</b> que carga la página de inicio (scripts, fuentes, analítica), porque se ejecutan en el navegador de sus visitantes.`],
[`<b>TLS floor:</b> TLS 1.0/1.1, RSA key exchange, HSTS, ML-KEM-1024 for CNSA 2.0.`, `<b>Configuração mínima de TLS:</b> TLS 1.0/1.1, troca de chaves RSA, HSTS, ML-KEM-1024 para o CNSA 2.0.`, `<b>Configuración mínima de TLS:</b> TLS 1.0/1.1, intercambio de claves RSA, HSTS, ML-KEM-1024 para CNSA 2.0.`],
[`<b>Certificates and DNS:</b> chain algorithms, lifetimes, CAA, HTTPS records, ECH and DNSSEC.`, `<b>Certificados e DNS:</b> algoritmos da cadeia, validade, CAA, registros HTTPS, ECH e DNSSEC.`, `<b>Certificados y DNS:</b> algoritmos de la cadena, vigencia, CAA, registros HTTPS, ECH y DNSSEC.`],
[`<b>Optional:</b> SSH, mail-client ports, LDAPS, RDP, SIP, XMPP, MQTT, DNS over TLS, NTS time servers and DNS resolvers.`, `<b>Opcional:</b> SSH, portas de clientes de e-mail, LDAPS, RDP, SIP, XMPP, MQTT, DNS over TLS, servidores de horário NTS e resolvedores DNS.`, `<b>Opcional:</b> SSH, puertos de clientes de correo, LDAPS, RDP, SIP, XMPP, MQTT, DNS over TLS, servidores de hora NTS y resolutores DNS.`],
[`How the score works`, `Como funciona a pontuação`, `Cómo funciona la puntuación`],
[`The score is out of 100. Key exchange carries most of the weight, because recorded traffic is the risk today:`, `A pontuação vai até 100. A troca de chaves tem a maior parte do peso, porque o tráfego gravado é o risco de hoje:`, `La puntuación es sobre 100. El intercambio de claves tiene la mayor parte del peso, porque el tráfico grabado es el riesgo de hoy:`],
[`Part`, `Parte`, `Parte`],
[`Weight`, `Peso`, `Peso`],
[`TLS configuration`, `Configuração TLS`, `Configuración TLS`],
[`Email downgrade protection (MTA-STS / DANE)`, `E-mail: criptografia obrigatória (MTA-STS / DANE)`, `Correo: cifrado obligatorio (MTA-STS / DANE)`],
[`Third parties`, `Terceiros`, `Terceros`],
[`Crypto agility (CAA, HTTPS record, ECH)`, `Agilidade criptográfica (CAA, registro HTTPS, ECH)`, `Agilidad criptográfica (CAA, registro HTTPS, ECH)`],
[`Each optional probe`, `Cada teste opcional`, `Cada prueba opcional`],
[`Parts that don't apply (a domain with no email, say) are left out and the rest is scaled to 100. Grades: A+ 95 and up, A 85, B 70, C 50, D 30, F below. The <b>verdict</b> ("Ready", "Partly ready", "Not ready") is stricter than the grade: it looks only at key exchange on your own servers, so one unprotected server shows up even when the score is high.`, `Partes que não se aplicam (um domínio sem e-mail, por exemplo) ficam de fora e o resto é ajustado para 100. Notas: A+ a partir de 95, A 85, B 70, C 50, D 30, F abaixo disso. O <b>veredito</b> ("Pronto", "Parcialmente pronto", "Não pronto") é mais rigoroso que a nota: considera só a troca de chaves nos seus próprios servidores, então um único servidor desprotegido aparece mesmo com pontuação alta.`, `Las partes que no aplican (un dominio sin correo, por ejemplo) se omiten y el resto se ajusta a 100. Calificaciones: A+ desde 95, A 85, B 70, C 50, D 30, F por debajo. El <b>veredicto</b> ("Listo", "Parcialmente listo", "No listo") es más estricto que la calificación: solo mira el intercambio de claves en sus propios servidores, así que un solo servidor sin protección aparece aunque la puntuación sea alta.`],
[`Each fix shows how many points it is worth. We compute that by applying the fix to a copy of your result and scoring it again, so the numbers add up to the projected score.`, `Cada correção mostra quantos pontos vale. Calculamos isso aplicando a correção a uma cópia do seu resultado e pontuando de novo, então os números somam a pontuação projetada.`, `Cada corrección muestra cuántos puntos vale. Lo calculamos aplicando la corrección a una copia de su resultado y puntuándola de nuevo, así que los números suman la puntuación proyectada.`],
[`The business view`, `A visão de negócios`, `La vista de negocio`],
[`Risk level`, `Nível de risco`, `Nivel de riesgo`],
[`<b>Critical</b>: the main website uses classical key exchange and the score is under 50. <b>High</b>: the website or inbound email isn't post-quantum, or the score is under 70. <b>Moderate</b>: the main services are protected but subdomains or other services aren't, or the score is under 85. <b>Low</b>: everything tested is protected.`, `<b>Crítico</b>: o site principal usa troca de chaves clássica e a pontuação é menor que 50. <b>Alto</b>: o site ou o e-mail de entrada não é pós-quântico, ou a pontuação é menor que 70. <b>Moderado</b>: os serviços principais estão protegidos, mas subdomínios ou outros serviços não, ou a pontuação é menor que 85. <b>Baixo</b>: tudo o que foi testado está protegido.`, `<b>Crítico</b>: el sitio principal usa intercambio de claves clásico y la puntuación es menor que 50. <b>Alto</b>: el sitio o el correo entrante no es poscuántico, o la puntuación es menor que 70. <b>Moderado</b>: los servicios principales están protegidos pero los subdominios u otros servicios no, o la puntuación es menor que 85. <b>Bajo</b>: todo lo probado está protegido.`],
[`Owners and effort`, `Responsáveis e esforço`, `Responsables y esfuerzo`],
[`Each fix names who usually does it (web team, email administrator, DNS administrator, or a supplier) and a typical effort. These are typical figures; your change process may add time.`, `Cada correção indica quem costuma fazê-la (equipe web, administrador de e-mail, administrador de DNS ou um fornecedor) e um esforço típico. São valores típicos; seu processo de mudanças pode acrescentar tempo.`, `Cada corrección indica quién suele hacerla (equipo web, administrador de correo, administrador de DNS o un proveedor) y un esfuerzo típico. Son cifras típicas; su proceso de cambios puede añadir tiempo.`],
[`Data-lifetime calculator`, `Calculadora de vida útil dos dados`, `Calculadora de vida útil de los datos`],
[`Based on Michele Mosca's rule of thumb: if <i>x</i> (how long data must stay secret) plus <i>y</i> (how long migration takes) is more than <i>z</i> (years until a quantum computer can break today's key exchange), data sent now is at risk. Nobody knows <i>z</i>. We default to 2035, the year NIST IR 8547 disallows classical key exchange, and let you pick earlier or later.`, `Baseada na regra prática de Michele Mosca: se <i>x</i> (por quanto tempo os dados precisam ficar secretos) mais <i>y</i> (quanto tempo leva a migração) for maior que <i>z</i> (anos até um computador quântico quebrar a troca de chaves atual), os dados enviados agora estão em risco. Ninguém conhece <i>z</i>. Usamos 2035 como padrão, o ano em que o NIST IR 8547 proíbe a troca de chaves clássica, e você pode escolher antes ou depois.`, `Basada en la regla práctica de Michele Mosca: si <i>x</i> (cuánto tiempo deben seguir secretos los datos) más <i>y</i> (cuánto tarda la migración) es mayor que <i>z</i> (años hasta que una computadora cuántica pueda romper el intercambio de claves actual), los datos enviados ahora están en riesgo. Nadie conoce <i>z</i>. Usamos 2035 por defecto, el año en que NIST IR 8547 prohíbe el intercambio de claves clásico, y puede elegir antes o después.`],
[`Each week we check the most popular sites on the <a href="https://tranco-list.eu">Tranco</a> research list (see the <a href="/leaderboard.html">leaderboard</a>). Your score is placed among them.`, `Toda semana verificamos os sites mais populares da lista de pesquisa <a href="https://tranco-list.eu">Tranco</a>, além de uma amostra por setor e de organizações da América Latina (veja o <a href="/leaderboard.html">ranking</a>). Sua pontuação é posicionada entre eles, por setor e por país quando há sites suficientes.`, `Cada semana revisamos los sitios más populares de la lista de investigación <a href="https://tranco-list.eu">Tranco</a>, más una muestra por sector y de organizaciones de América Latina (vea el <a href="/leaderboard.html">ranking</a>). Su puntuación se ubica entre ellos, por sector y por país cuando hay suficientes sitios.`],
[`We relate findings to NIST IR 8547, the EU coordinated PQC roadmap, PCI DSS 4.0 (requirements 4.2.1 and 12.3.3), DORA (RTS 2024/1774, articles 6 and 7), NIS2 (article 21(2)(h)) and CNSA 2.0. This is guidance to help you talk to auditors and customers, based only on what can be seen from outside. It is not legal advice and not a certification.`, `Relacionamos as constatações com o NIST IR 8547, o roteiro coordenado de PQC da UE, PCI DSS 4.0 (requisitos 4.2.1 e 12.3.3), DORA (RTS 2024/1774, artigos 6 e 7), NIS2 (artigo 21(2)(h)) e CNSA 2.0. É uma orientação para ajudar na conversa com auditores e clientes, baseada apenas no que pode ser visto de fora. Não é aconselhamento jurídico nem certificação.`, `Relacionamos los hallazgos con NIST IR 8547, la hoja de ruta coordinada de PQC de la UE, PCI DSS 4.0 (requisitos 4.2.1 y 12.3.3), DORA (RTS 2024/1774, artículos 6 y 7), NIS2 (artículo 21(2)(h)) y CNSA 2.0. Es una orientación para ayudarle a hablar con auditores y clientes, basada solo en lo que se ve desde afuera. No es asesoría legal ni una certificación.`],
[`Glossary`, `Glossário`, `Glosario`],
[`FAQ`, `Perguntas frequentes`, `Preguntas frecuentes`],
[`Module-Lattice Key Encapsulation Mechanism, NIST FIPS 203. The post-quantum standard for agreeing on an encryption key.`, `Module-Lattice Key Encapsulation Mechanism, NIST FIPS 203. O padrão pós-quântico para combinar uma chave de criptografia.`, `Module-Lattice Key Encapsulation Mechanism, NIST FIPS 203. El estándar poscuántico para acordar una clave de cifrado.`],
[`Hybrid`, `Híbrido`, `Híbrido`],
[`Classical and post-quantum key exchange used together (X25519MLKEM768). Safe if either one holds.`, `Troca de chaves clássica e pós-quântica usadas juntas (X25519MLKEM768). Segura se qualquer uma delas resistir.`, `Intercambio de claves clásico y poscuántico usados juntos (X25519MLKEM768). Seguro si cualquiera de los dos resiste.`],
[`The post-quantum signature standard (FIPS 204). Public certificate authorities can't issue it yet.`, `O padrão pós-quântico de assinatura (FIPS 204). As autoridades certificadoras públicas ainda não podem emiti-lo.`, `El estándar poscuántico de firma (FIPS 204). Las autoridades certificadoras públicas todavía no pueden emitirlo.`],
[`Harvest now, decrypt later`, `Gravar agora, decifrar depois (harvest now, decrypt later)`, `Grabar ahora, descifrar después (harvest now, decrypt later)`],
[`Recording encrypted traffic today to decrypt it once quantum computers are strong enough.`, `Gravar tráfego criptografado hoje para decifrá-lo quando os computadores quânticos forem fortes o suficiente.`, `Grabar tráfico cifrado hoy para descifrarlo cuando las computadoras cuánticas sean lo bastante potentes.`],
[`Forward secrecy`, `Forward secrecy (sigilo das sessões passadas)`, `Forward secrecy (secreto de las sesiones pasadas)`],
[`Each session uses a fresh key, so a stolen server key doesn't unlock old recordings. RSA key exchange doesn't have it.`, `Cada sessão usa uma chave nova, então uma chave de servidor roubada não abre gravações antigas. A troca de chaves RSA não tem isso.`, `Cada sesión usa una clave nueva, así que una clave de servidor robada no abre grabaciones antiguas. El intercambio de claves RSA no lo tiene.`],
[`NSA's algorithm suite for US national security systems, which requires ML-KEM-1024 on a fixed timeline.`, `O conjunto de algoritmos da NSA para sistemas de segurança nacional dos EUA, que exige ML-KEM-1024 em um cronograma fixo.`, `El conjunto de algoritmos de la NSA para sistemas de seguridad nacional de EE. UU., que exige ML-KEM-1024 con un calendario fijo.`],
[`A policy that makes other mail servers use verified TLS when delivering to you.`, `Uma política que faz outros servidores de e-mail usarem TLS verificado ao entregar para você.`, `Una política que obliga a otros servidores de correo a usar TLS verificado al entregarle correo.`],
[`TLSA records, protected by DNSSEC, that pin your mail server's certificate.`, `Registros TLSA, protegidos por DNSSEC, que fixam o certificado do seu servidor de e-mail.`, `Registros TLSA, protegidos por DNSSEC, que fijan el certificado de su servidor de correo.`],
[`Daily reports from other mail servers about TLS failures delivering to you.`, `Relatórios diários de outros servidores de e-mail sobre falhas de TLS ao entregar para você.`, `Informes diarios de otros servidores de correo sobre fallos de TLS al entregarle correo.`],
[`Encrypted Client Hello. Hides which site a visitor connects to.`, `Encrypted Client Hello. Oculta a qual site um visitante se conecta.`, `Encrypted Client Hello. Oculta a qué sitio se conecta un visitante.`],
[`A DNS record naming which certificate authorities may issue for your domain.`, `Um registro DNS que indica quais autoridades certificadoras podem emitir para o seu domínio.`, `Un registro DNS que indica qué autoridades certificadoras pueden emitir para su dominio.`],
[`Tells browsers to always use HTTPS for your site.`, `Diz aos navegadores para sempre usarem HTTPS no seu site.`, `Indica a los navegadores que siempre usen HTTPS en su sitio.`],
[`Signatures on DNS answers. No post-quantum DNSSEC algorithm exists yet.`, `Assinaturas nas respostas DNS. Ainda não existe algoritmo DNSSEC pós-quântico.`, `Firmas en las respuestas DNS. Todavía no existe un algoritmo DNSSEC poscuántico.`],
[`The newest web transport, with its own TLS handshake.`, `O transporte web mais recente, com seu próprio handshake TLS.`, `El transporte web más reciente, con su propio handshake TLS.`],
[`Cryptography Bill of Materials (CycloneDX 1.6): a machine-readable inventory of the cryptography in use.`, `Cryptography Bill of Materials (CycloneDX 1.6): um inventário legível por máquina da criptografia em uso.`, `Cryptography Bill of Materials (CycloneDX 1.6): un inventario legible por máquina de la criptografía en uso.`],
[`Is the check safe to run against production?`, `A verificação é segura para rodar em produção?`, `¿Es segura la verificación contra producción?`],
[`Yes. It makes a few dozen ordinary handshakes, spread over the servers behind the name, with a per-server rate cap. Results are shared for five minutes, and each domain can be checked only a few times an hour from all visitors together.`, `Sim. Ela faz algumas dezenas de handshakes comuns, distribuídos entre os servidores por trás do nome, com limite de taxa por servidor. Os resultados são compartilhados por cinco minutos, e cada domínio só pode ser verificado algumas vezes por hora somando todos os visitantes.`, `Sí. Hace unas decenas de handshakes comunes, repartidos entre los servidores detrás del nombre, con un límite por servidor. Los resultados se comparten durante cinco minutos y cada dominio solo puede verificarse unas pocas veces por hora sumando todos los visitantes.`],
[`Do you store my results?`, `Vocês guardam meus resultados?`, `¿Guardan mis resultados?`],
[`Only the score history for each domain (score, grade and date), used for the trend line and the badge. No visitor data, no cookies for tracking, no analytics. The count of checks is a single number.`, `Só o histórico de pontuação de cada domínio (pontuação, nota e data), usado na linha de tendência e no selo. Nenhum dado de visitantes, nenhum cookie de rastreamento, nenhum analytics. A contagem de verificações é um único número.`, `Solo el historial de puntuación de cada dominio (puntuación, calificación y fecha), usado para la línea de tendencia y la insignia. Ningún dato de visitantes, ninguna cookie de rastreo, ninguna analítica. El conteo de verificaciones es un único número.`],
[`Why is my grade A but the verdict "Partly ready"?`, `Por que minha nota é A, mas o veredito é "Parcialmente pronto"?`, `¿Por qué mi calificación es A pero el veredicto es "Parcialmente listo"?`],
[`The grade is a weighted score; the verdict flags any of your own servers still on classical key exchange. One old subdomain can keep the verdict at "Partly ready" while the score stays high.`, `A nota é uma pontuação ponderada; o veredito aponta qualquer servidor seu que ainda use troca de chaves clássica. Um subdomínio antigo pode manter o veredito em "Parcialmente pronto" enquanto a pontuação continua alta.`, `La calificación es una puntuación ponderada; el veredicto señala cualquiera de sus servidores que todavía use intercambio de claves clásico. Un subdominio antiguo puede dejar el veredicto en "Parcialmente listo" aunque la puntuación siga alta.`],
[`Why don't certificates or DNSSEC count toward the verdict?`, `Por que certificados e DNSSEC não contam no veredito?`, `¿Por qué los certificados y DNSSEC no cuentan para el veredicto?`],
[`Because you can't fix them yet: public certificate authorities don't issue ML-DSA certificates, and there is no post-quantum DNSSEC algorithm. They're shown so you can track them. Key exchange is what protects recorded traffic, and you can fix that today.`, `Porque ainda não dá para corrigi-los: as autoridades certificadoras públicas não emitem certificados ML-DSA, e não existe algoritmo DNSSEC pós-quântico. Eles aparecem para você acompanhar. A troca de chaves é o que protege o tráfego gravado, e isso você pode corrigir hoje.`, `Porque todavía no se pueden corregir: las autoridades certificadoras públicas no emiten certificados ML-DSA y no existe un algoritmo DNSSEC poscuántico. Se muestran para que pueda seguirlos. El intercambio de claves es lo que protege el tráfico grabado, y eso puede corregirlo hoy.`],
[`Our CDN or email provider handles TLS. What can we do?`, `Nossa CDN ou nosso provedor de e-mail cuida do TLS. O que podemos fazer?`, `Nuestra CDN o proveedor de correo maneja el TLS. ¿Qué podemos hacer?`],
[`The supplier table names them. Most large CDNs and Google Workspace already use ML-KEM; for the rest, ask for a date in writing. The "Copy as ticket" button gives you the request text.`, `A tabela de fornecedores mostra quem são. A maioria das grandes CDNs e o Google Workspace já usam ML-KEM; para os demais, peça uma data por escrito. O botão "Copiar como chamado" gera o texto do pedido.`, `La tabla de proveedores los nombra. La mayoría de las grandes CDN y Google Workspace ya usan ML-KEM; para el resto, pida una fecha por escrito. El botón "Copiar como ticket" le da el texto de la solicitud.`],
[`Can we run it ourselves, or in CI?`, `Podemos rodar por conta própria, ou no CI?`, `¿Podemos ejecutarlo nosotros, o en CI?`],
[`Yes. The checker is open source (Apache 2.0). Run <code>pq check yourcompany.com</code>, export JSON, CSV, Markdown or a CycloneDX CBOM, and fail a pipeline when the score drops. See <a href="https://github.com/mhmtkcn/pq">GitHub</a>.`, `Sim. O verificador é código aberto (Apache 2.0). Rode <code>pq check suaempresa.com.br</code>, exporte JSON, CSV, Markdown ou um CBOM CycloneDX, e faça um pipeline falhar quando a pontuação cair. Veja o <a href="https://github.com/mhmtkcn/pq">GitHub</a>.`, `Sí. El verificador es de código abierto (Apache 2.0). Ejecute <code>pq check suempresa.com</code>, exporte JSON, CSV, Markdown o un CBOM CycloneDX, y haga fallar un pipeline cuando baje la puntuación. Vea <a href="https://github.com/mhmtkcn/pq">GitHub</a>.`],
[`Can we monitor our business over time?`, `Podemos acompanhar nossa empresa ao longo do tempo?`, `¿Podemos seguir a nuestra empresa en el tiempo?`],
[`Under any result, "Monitor this business weekly" emails you when the weekly score changes (when monitoring is switched on for this site). You confirm by email first and can stop with one click.`, `Abaixo de qualquer resultado, "Monitorar esta empresa semanalmente" envia um e-mail quando a pontuação semanal muda (quando o monitoramento está ativado neste site). Você confirma por e-mail primeiro e pode parar com um clique.`, `Debajo de cualquier resultado, "Monitorear esta empresa cada semana" le envía un correo cuando cambia la puntuación semanal (cuando el monitoreo está activado en este sitio). Primero confirma por correo y puede detenerlo con un clic.`],

// glossary tooltips on the results page
[`Module-Lattice Key Encapsulation Mechanism (NIST FIPS 203, 2024): the standard post-quantum way for two computers to agree on an encryption key.`, `Module-Lattice Key Encapsulation Mechanism (NIST FIPS 203, 2024): o padrão pós-quântico para dois computadores combinarem uma chave de criptografia.`, `Module-Lattice Key Encapsulation Mechanism (NIST FIPS 203, 2024): el estándar poscuántico para que dos computadoras acuerden una clave de cifrado.`],
[`Hybrid key exchange: classical X25519 plus ML-KEM-768 together. It stays safe if either one holds. Current Chrome, Edge, Firefox and Safari use it.`, `Troca de chaves híbrida: X25519 clássico mais ML-KEM-768 juntos. Continua segura se qualquer um resistir. As versões atuais do Chrome, Edge, Firefox e Safari a usam.`, `Intercambio de claves híbrido: X25519 clásico más ML-KEM-768 juntos. Sigue siendo seguro si cualquiera de los dos resiste. Las versiones actuales de Chrome, Edge, Firefox y Safari lo usan.`],
[`Recording encrypted traffic today to decrypt it once a large quantum computer exists. The reason to move key exchange first.`, `Gravar tráfego criptografado hoje para decifrá-lo quando existir um grande computador quântico. É o motivo para migrar a troca de chaves primeiro.`, `Grabar tráfico cifrado hoy para descifrarlo cuando exista una gran computadora cuántica. Es la razón para migrar primero el intercambio de claves.`],
[`NSA's Commercial National Security Algorithm Suite 2.0: post-quantum requirements and dates for US national security systems.`, `Commercial National Security Algorithm Suite 2.0 da NSA: requisitos e prazos pós-quânticos para sistemas de segurança nacional dos EUA.`, `Commercial National Security Algorithm Suite 2.0 de la NSA: requisitos y plazos poscuánticos para sistemas de seguridad nacional de EE. UU.`],
[`A published policy telling other mail servers to always use verified TLS when delivering email to you, so encryption can't be stripped.`, `Uma política publicada que diz a outros servidores de e-mail para sempre usarem TLS verificado ao entregar para você, para que a criptografia não possa ser removida.`, `Una política publicada que indica a otros servidores de correo que siempre usen TLS verificado al entregarle correo, para que el cifrado no pueda quitarse.`],
[`Encrypted Client Hello: hides which site a visitor connects to from anyone watching the network.`, `Encrypted Client Hello: oculta a qual site um visitante se conecta de quem observa a rede.`, `Encrypted Client Hello: oculta a qué sitio se conecta un visitante a quien observa la red.`],
[`Certification Authority Authorization: a DNS record naming which certificate authorities may issue certificates for your domain.`, `Certification Authority Authorization: um registro DNS que indica quais autoridades certificadoras podem emitir certificados para o seu domínio.`, `Certification Authority Authorization: un registro DNS que indica qué autoridades certificadoras pueden emitir certificados para su dominio.`],
[`HTTP Strict Transport Security: tells browsers to only ever use HTTPS for your site.`, `HTTP Strict Transport Security: diz aos navegadores para usarem só HTTPS no seu site.`, `HTTP Strict Transport Security: indica a los navegadores que solo usen HTTPS en su sitio.`],
[`Digital signatures on DNS answers, so they can't be forged in transit.`, `Assinaturas digitais nas respostas DNS, para que não possam ser falsificadas no caminho.`, `Firmas digitales en las respuestas DNS, para que no puedan falsificarse en tránsito.`],
[`Cryptography Bill of Materials (CycloneDX): a machine-readable inventory of the algorithms, protocols and certificates in use.`, `Cryptography Bill of Materials (CycloneDX): um inventário legível por máquina dos algoritmos, protocolos e certificados em uso.`, `Cryptography Bill of Materials (CycloneDX): un inventario legible por máquina de los algoritmos, protocolos y certificados en uso.`],
[`Each session uses a fresh key, so stealing the server's long-term key later doesn't open old recordings.`, `Cada sessão usa uma chave nova, então roubar depois a chave de longo prazo do servidor não abre gravações antigas.`, `Cada sesión usa una clave nueva, así que robar después la clave a largo plazo del servidor no abre grabaciones antiguas.`],
[`Classical and post-quantum key exchange combined, so a flaw in either one alone doesn't expose the traffic.`, `Troca de chaves clássica e pós-quântica combinadas, para que uma falha em apenas uma delas não exponha o tráfego.`, `Intercambio de claves clásico y poscuántico combinados, para que una falla en solo uno de ellos no exponga el tráfico.`],
];

const norm = s => String(s).replace(/\s+/g, " ").trim();
const D = {};
if (lang !== "en") { const i = lang === "pt" ? 1 : 2; for (const r of T) D[norm(r[0])] = r[i]; }

// t translates one English string and fills {name} placeholders.
window.t = (s, vars) => {
  let out = D[norm(s)] ?? s;
  if (vars) out = out.replace(/\{(\w+)\}/g, (m, k) => k in vars ? vars[k] : m);
  return out;
};

// translateTree replaces any element, text node or attribute whose English
// content is in the table.
const SKIP = /^(SCRIPT|STYLE|SVG|TEMPLATE|TEXTAREA|PRE|CODE|INPUT|SELECT)$/;
window.translateTree = root => {
  if (lang === "en" || !root) return;
  const walk = el => {
    for (const a of ["placeholder", "aria-label", "title"]) { const v = el.getAttribute(a); if (v && D[norm(v)] !== undefined) el.setAttribute(a, D[norm(v)]); }
    const h = el.innerHTML;
    if (h.length < 1600 && D[norm(h)] !== undefined) { el.innerHTML = D[norm(h)]; return; }
    for (const n of [...el.childNodes]) {
      if (n.nodeType === 3) { const k = norm(n.textContent); if (k && D[k] !== undefined) n.textContent = n.textContent.replace(n.textContent.trim(), D[k]); }
      else if (n.nodeType === 1 && !SKIP.test(n.tagName.toUpperCase())) walk(n);
      else if (n.nodeType === 1 && n.tagName === "SELECT") for (const o of n.options) { const k = norm(o.text); if (D[k] !== undefined) o.text = D[k]; }
    }
  };
  walk(root);
};

// Language switcher: a globe button at the end of the header nav that opens
// a short menu of native names, plus a plain line of links in the footer.
// Each choice is a real link to the same page with ?lang=, so it works with
// a middle click and keeps the domain being viewed.
const NAMES = [["en", "English"], ["pt", "Português"], ["es", "Español"]];
const hrefFor = v => { const u = new URL(location.href); u.searchParams.set("lang", v); return u.pathname + u.search + u.hash; };
const GLOBE = `<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/></svg>`;
function picker(){
  const nav = document.querySelector("header.top nav");
  if (nav && !nav.querySelector(".lang")) {
    const box = document.createElement("div");
    box.className = "lang";
    const cur = NAMES.find(n => n[0] === lang)[1];
    box.innerHTML = `<button type="button" class="lang-btn" aria-haspopup="true" aria-expanded="false" aria-label="${t("Language")}: ${cur}" title="${t("Language")}">${GLOBE}<span>${lang.toUpperCase()}</span><svg class="chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5 6 7.5 9 4.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></button>
      <ul class="lang-menu" hidden>${NAMES.map(([v, n]) => `<li><a href="${hrefFor(v)}" hreflang="${v}" lang="${v}"${v === lang ? ' aria-current="true"' : ""}>${n}</a></li>`).join("")}</ul>`;
    nav.append(box);
    const btn = box.querySelector("button"), menu = box.querySelector("ul");
    const open = on => { menu.hidden = !on; btn.setAttribute("aria-expanded", String(on)); if (on) (menu.querySelector("[aria-current]") || menu.querySelector("a")).focus(); };
    btn.addEventListener("click", () => open(menu.hidden));
    document.addEventListener("click", e => { if (!box.contains(e.target)) open(false); });
    box.addEventListener("keydown", e => {
      const links = [...menu.querySelectorAll("a")], i = links.indexOf(document.activeElement);
      if (e.key === "Escape") { open(false); btn.focus(); }
      else if (e.key === "ArrowDown" && !menu.hidden) { e.preventDefault(); links[(i + 1) % links.length].focus(); }
      else if (e.key === "ArrowUp" && !menu.hidden) { e.preventDefault(); links[(i - 1 + links.length) % links.length].focus(); }
    });
  }
  const foot = document.querySelector("footer");
  if (foot && !foot.querySelector(".langfoot")) {
    const s = document.createElement("span");
    s.className = "langfoot";
    s.innerHTML = GLOBE + NAMES.map(([v, n]) => v === lang ? `<b>${n}</b>` : `<a href="${hrefFor(v)}" hreflang="${v}" lang="${v}">${n}</a>`).join("");
    foot.append(s);
  }
}
document.title = t(document.title);
const ready = () => { picker(); translateTree(document.body); };
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready); else ready();
})();
