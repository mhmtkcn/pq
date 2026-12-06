// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// Portuguese (Brazil) and Spanish (Latin America) for the business layer of
// a report: the executive summary, risk, owners and effort, action titles,
// suppliers, regulations, deadlines and section titles. The engineering
// detail (findings and config fixes) stays in English.
//
// The checker always produces English; localize translates a copy of the
// report when a page asks for ?lang=pt or ?lang=es. Entries are exact
// strings, or patterns where %d and %s stand for numbers and text that are
// carried over.

import (
	"regexp"
	"strings"
)

var languages = []string{"en", "pt", "es"}

type tr struct{ en, pt, es string }

var catalog = []tr{
	// overall headlines
	{"We couldn't reach any service on this domain that uses TLS.", "Não conseguimos acessar nenhum serviço deste domínio que use TLS.", "No pudimos acceder a ningún servicio de este dominio que use TLS."},
	{"Traffic to this domain is protected with post-quantum key exchange.", "O tráfego deste domínio está protegido com troca de chaves pós-quântica.", "El tráfico de este dominio está protegido con intercambio de claves poscuántico."},
	{"Traffic to this domain uses classical key exchange only. It could be recorded today and decrypted later.", "O tráfego deste domínio usa apenas troca de chaves clássica. Pode ser gravado hoje e decifrado depois.", "El tráfico de este dominio usa solo intercambio de claves clásico. Puede grabarse hoy y descifrarse más adelante."},
	{"Some services use post-quantum key exchange, others don't yet.", "Alguns serviços usam troca de chaves pós-quântica; outros ainda não.", "Algunos servicios usan intercambio de claves poscuántico; otros todavía no."},

	// risk
	{"Low", "Baixo", "Bajo"}, {"Moderate", "Moderado", "Moderado"}, {"High", "Alto", "Alto"}, {"Critical", "Crítico", "Crítico"},
	{"Well prepared. Your customers' traffic is protected against harvest-now, decrypt-later attacks.", "Bem preparado. O tráfego dos seus clientes está protegido contra quem grava dados hoje para decifrá-los no futuro.", "Bien preparado. El tráfico de sus clientes está protegido contra quienes graban datos hoy para descifrarlos en el futuro."},
	{"Mostly prepared. The main services are protected; a few secondary ones still need work.", "Quase pronto. Os serviços principais estão protegidos; alguns secundários ainda precisam de ajustes.", "Casi listo. Los servicios principales están protegidos; algunos secundarios todavía necesitan trabajo."},
	{"Exposed. Some important traffic can be recorded now and decrypted later.", "Exposto. Parte do tráfego importante pode ser gravada agora e decifrada depois.", "Expuesto. Parte del tráfico importante puede grabarse ahora y descifrarse después."},
	{"Highly exposed. The website itself uses encryption that a future quantum computer can break.", "Muito exposto. O próprio site usa criptografia que um futuro computador quântico pode quebrar.", "Muy expuesto. El propio sitio web usa cifrado que una futura computadora cuántica puede romper."},
	{"Customer traffic to your website can be recorded today and decrypted once quantum computers are strong enough: logins, form data, session cookies.", "O tráfego dos clientes no seu site pode ser gravado hoje e decifrado quando os computadores quânticos forem fortes o suficiente: logins, dados de formulários, cookies de sessão.", "El tráfico de los clientes en su sitio puede grabarse hoy y descifrarse cuando las computadoras cuánticas sean lo bastante potentes: inicios de sesión, datos de formularios, cookies de sesión."},
	{"Email arriving at your company is protected with classical encryption only, so contracts, invoices and password resets sent to you could be read later.", "Os e-mails que chegam à sua empresa usam apenas criptografia clássica, então contratos, faturas e redefinições de senha enviados a vocês podem ser lidos no futuro.", "El correo que llega a su empresa usa solo cifrado clásico, así que contratos, facturas y restablecimientos de contraseña podrían leerse en el futuro."},
	{"%d of your subdomains (often logins, APIs or portals) still use classical encryption.", "%d dos seus subdomínios (muitas vezes logins, APIs ou portais) ainda usam criptografia clássica.", "%d de sus subdominios (a menudo inicios de sesión, APIs o portales) todavía usan cifrado clásico."},
	{"%d other services (email apps, remote access, directory or IoT ports) still use classical encryption.", "%d outros serviços (apps de e-mail, acesso remoto, diretório ou portas de IoT) ainda usam criptografia clássica.", "%d servicios más (apps de correo, acceso remoto, directorio o puertos IoT) todavía usan cifrado clásico."},
	{"Nothing forces other mail servers to encrypt email to you, so an attacker on the network could read it in the clear, quantum computer or not.", "Nada obriga outros servidores a criptografar os e-mails enviados a vocês, então um atacante na rede poderia lê-los em texto puro, com ou sem computador quântico.", "Nada obliga a otros servidores a cifrar el correo que les envían, así que un atacante en la red podría leerlo en claro, con o sin computadora cuántica."},
	{"%s is past its deprecation date: %s", "%s já passou da data de descontinuação: %s", "%s ya pasó su fecha de retiro: %s"},
	{"Your website already uses post-quantum encryption with every visitor whose browser supports it (current Chrome, Edge, Firefox and Safari).", "Seu site já usa criptografia pós-quântica com todo visitante cujo navegador a suporta (versões atuais do Chrome, Edge, Firefox e Safari).", "Su sitio ya usa cifrado poscuántico con cada visitante cuyo navegador lo admite (versiones actuales de Chrome, Edge, Firefox y Safari)."},
	{"Email to your company arrives over post-quantum encryption.", "Os e-mails para a sua empresa chegam com criptografia pós-quântica.", "El correo para su empresa llega con cifrado poscuántico."},

	// owners and effort
	{"Vendor: %s", "Fornecedor: %s", "Proveedor: %s"},
	{"A setting or a support ticket", "Uma configuração ou um chamado de suporte", "Una configuración o un ticket de soporte"},
	{"Web or infrastructure team", "Equipe de web ou infraestrutura", "Equipo de web o infraestructura"},
	{"Half a day to a sprint (TLS library upgrade)", "De meio dia a uma sprint (atualizar a biblioteca TLS)", "De medio día a un sprint (actualizar la biblioteca TLS)"},
	{"Ask the provider; nothing to change on your side", "Peça ao provedor; nada a mudar do seu lado", "Pídalo al proveedor; nada que cambiar de su lado"},
	{"Email administrator", "Administrador de e-mail", "Administrador de correo"},
	{"Half a day (mail server and OpenSSL upgrade)", "Meio dia (atualizar o servidor de e-mail e o OpenSSL)", "Medio día (actualizar el servidor de correo y OpenSSL)"},
	{"Marketing or web team, with the vendor", "Equipe de marketing ou web, com o fornecedor", "Equipo de marketing o web, con el proveedor"},
	{"Vendor request, or swap the provider", "Pedido ao fornecedor ou troca de provedor", "Pedido al proveedor o cambio de proveedor"},
	{"Infrastructure team", "Equipe de infraestrutura", "Equipo de infraestructura"},
	{"Half a day per service", "Meio dia por serviço", "Medio día por servicio"},
	{"Under an hour (one config line)", "Menos de uma hora (uma linha de configuração)", "Menos de una hora (una línea de configuración)"},
	{"Email or DNS administrator", "Administrador de e-mail ou DNS", "Administrador de correo o DNS"},
	{"An hour to publish, then 1 to 2 weeks in testing mode", "Uma hora para publicar, depois 1 a 2 semanas em modo de teste", "Una hora para publicar y luego 1 a 2 semanas en modo de prueba"},
	{"DNS administrator", "Administrador de DNS", "Administrador de DNS"},
	{"15 minutes at your DNS host", "15 minutos no seu provedor de DNS", "15 minutos en su proveedor de DNS"},
	{"Web team or CDN", "Equipe de web ou CDN", "Equipo de web o CDN"},
	{"A setting at most CDNs; harder on your own servers", "Uma configuração na maioria das CDNs; mais trabalhoso em servidores próprios", "Una configuración en la mayoría de las CDN; más trabajo en servidores propios"},
	{"An hour to automate renewals", "Uma hora para automatizar a renovação", "Una hora para automatizar la renovación"},
	{"IT team", "Equipe de TI", "Equipo de TI"},

	// action titles
	{"Worth knowing", "Bom saber", "Conviene saber"},
	{"Turn on HSTS so browsers always use HTTPS", "Ativar o HSTS para que os navegadores sempre usem HTTPS", "Activar HSTS para que los navegadores siempre usen HTTPS"},
	{"Turn off TLS 1.0 and 1.1", "Desativar o TLS 1.0 e 1.1", "Desactivar TLS 1.0 y 1.1"},
	{"Turn off RSA key exchange", "Desativar a troca de chaves RSA", "Desactivar el intercambio de claves RSA"},
	{"Automate certificate renewal", "Automatizar a renovação de certificados", "Automatizar la renovación de certificados"},
	{"Fix the certificate chain", "Corrigir a cadeia de certificados", "Corregir la cadena de certificados"},
	{"Turn on post-quantum encryption for HTTP/3", "Ativar criptografia pós-quântica no HTTP/3", "Activar cifrado poscuántico en HTTP/3"},
	{"Stop attackers stripping email encryption (MTA-STS)", "Tornar obrigatória a criptografia dos e-mails recebidos (MTA-STS)", "Hacer obligatorio el cifrado del correo entrante (MTA-STS)"},
	{"Sign your DNS (DNSSEC)", "Assinar o seu DNS (DNSSEC)", "Firmar su DNS (DNSSEC)"},
	{"Fix DNSSEC weaknesses", "Corrigir pontos fracos do DNSSEC", "Corregir debilidades de DNSSEC"},
	{"Say which certificate authorities may issue for you (CAA)", "Definir quais autoridades certificadoras podem emitir para você (CAA)", "Indicar qué autoridades certificadoras pueden emitir para usted (CAA)"},
	{"Publish an HTTPS DNS record", "Publicar um registro DNS do tipo HTTPS", "Publicar un registro DNS de tipo HTTPS"},
	{"Hide which site visitors connect to (ECH)", "Ocultar a qual site os visitantes se conectam (ECH)", "Ocultar a qué sitio se conectan los visitantes (ECH)"},
	{"Turn on post-quantum encryption on your web servers", "Ativar criptografia pós-quântica nos seus servidores web", "Activar cifrado poscuántico en sus servidores web"},
	{"Turn on post-quantum encryption for incoming email", "Ativar criptografia pós-quântica no e-mail recebido", "Activar cifrado poscuántico en el correo entrante"},
	{"Ask the outside services on your homepage to turn on post-quantum encryption", "Pedir aos serviços externos da sua página inicial que ativem criptografia pós-quântica", "Pedir a los servicios externos de su página de inicio que activen cifrado poscuántico"},
	{"Turn on post-quantum encryption on your other services", "Ativar criptografia pós-quântica nos seus outros serviços", "Activar cifrado poscuántico en sus otros servicios"},

	// suppliers
	{"CDN / TLS for your website", "CDN / TLS do seu site", "CDN / TLS de su sitio"},
	{"Inbound email", "E-mail recebido", "Correo entrante"},
	{"Loaded by your homepage", "Carregado pela sua página inicial", "Cargado por su página de inicio"},
	{"DNS hosting", "Hospedagem de DNS", "Alojamiento de DNS"},

	// regulations
	{"EU PQC roadmap", "Roteiro PQC da UE", "Hoja de ruta PQC de la UE"},
	{"Move off quantum-vulnerable key establishment (deprecated after 2030, disallowed after 2035)", "Deixar de usar troca de chaves vulnerável a computadores quânticos (desaconselhada após 2030, proibida após 2035)", "Dejar de usar el intercambio de claves vulnerable a computadoras cuánticas (desaconsejado después de 2030, prohibido después de 2035)"},
	{"Every tested connection already uses ML-KEM.", "Todas as conexões testadas já usam ML-KEM.", "Todas las conexiones probadas ya usan ML-KEM."},
	{"%d tested connections still use classical key exchange.", "%d conexões testadas ainda usam troca de chaves clássica.", "%d conexiones probadas todavía usan intercambio de claves clásico."},
	{"Start the transition by end of 2026; high-risk systems by end of 2030", "Iniciar a transição até o fim de 2026; sistemas de alto risco até o fim de 2030", "Iniciar la transición antes de fines de 2026; sistemas de alto riesgo antes de fines de 2030"},
	{"Public-facing TLS is usually one of the first systems in scope. Keep this report and the CBOM as evidence of where you stand.", "O TLS exposto ao público costuma ser um dos primeiros sistemas incluídos. Guarde este relatório e o CBOM como evidência da sua situação.", "El TLS expuesto al público suele ser uno de los primeros sistemas incluidos. Guarde este informe y el CBOM como evidencia de su situación."},
	{"Req. 4.2.1: strong cryptography for cardholder data in transit; Req. 12.3.3: annual review of cipher suites and protocols in use", "Req. 4.2.1: criptografia forte para dados de cartão em trânsito; Req. 12.3.3: revisão anual das suítes de cifra e protocolos em uso", "Req. 4.2.1: criptografía robusta para datos de tarjetas en tránsito; Req. 12.3.3: revisión anual de los conjuntos de cifrado y protocolos en uso"},
	{"No TLS 1.0/1.1 found. The CBOM export is a ready-made inventory for the 12.3.3 review.", "Nenhum TLS 1.0/1.1 encontrado. O CBOM exportado é um inventário pronto para a revisão 12.3.3.", "No se encontró TLS 1.0/1.1. El CBOM exportado es un inventario listo para la revisión 12.3.3."},
	{"TLS 1.0/1.1 is still accepted, which assessors treat as not strong cryptography. The CBOM export helps with the 12.3.3 inventory.", "O TLS 1.0/1.1 ainda é aceito, o que os auditores não consideram criptografia forte. O CBOM exportado ajuda no inventário 12.3.3.", "Todavía se acepta TLS 1.0/1.1, que los evaluadores no consideran criptografía robusta. El CBOM exportado ayuda con el inventario 12.3.3."},
	{"RTS (EU) 2024/1774, Art. 6 and 7: encryption policy and cryptographic controls, kept up to date with developments in cryptanalysis", "RTS (UE) 2024/1774, art. 6 e 7: política de criptografia e controles criptográficos, atualizados conforme a evolução da criptoanálise", "RTS (UE) 2024/1774, art. 6 y 7: política de cifrado y controles criptográficos, actualizados según la evolución del criptoanálisis"},
	{"For EU financial entities. A dated report, the deadlines view and the CBOM show that quantum risk is being tracked.", "Para entidades financeiras da UE. Um relatório com data, a lista de prazos e o CBOM comprovam que o risco quântico está sendo acompanhado.", "Para entidades financieras de la UE. Un informe con fecha, la lista de plazos y el CBOM demuestran que se le da seguimiento al riesgo cuántico."},
	{"Art. 21(2)(h): policies and procedures on cryptography and encryption", "Art. 21(2)(h): políticas e procedimentos de criptografia e cifragem", "Art. 21(2)(h): políticas y procedimientos de criptografía y cifrado"},
	{"For essential and important entities in the EU. Use the fix list as the action plan behind your cryptography policy.", "Para entidades essenciais e importantes da UE. Use a lista de correções como plano de ação da sua política de criptografia.", "Para entidades esenciales e importantes de la UE. Use la lista de correcciones como plan de acción de su política de criptografía."},
	{"US national security systems: web servers and cloud services prefer ML-KEM-1024 now, use it exclusively by 2033", "Sistemas de segurança nacional dos EUA: servidores web e serviços em nuvem devem preferir ML-KEM-1024 agora e usá-lo exclusivamente até 2033", "Sistemas de seguridad nacional de EE. UU.: servidores web y servicios en la nube deben preferir ML-KEM-1024 ahora y usarlo en exclusiva antes de 2033"},
	{"The website accepts ML-KEM-1024.", "O site aceita ML-KEM-1024.", "El sitio acepta ML-KEM-1024."},
	{"Only relevant if you supply US national security systems. The website doesn't accept ML-KEM-1024 yet.", "Só é relevante se você fornece para sistemas de segurança nacional dos EUA. O site ainda não aceita ML-KEM-1024.", "Solo es relevante si provee a sistemas de seguridad nacional de EE. UU. El sitio todavía no acepta ML-KEM-1024."},

	// deadlines
	{"Classical key exchange (ECDH, RSA)", "Troca de chaves clássica (ECDH, RSA)", "Intercambio de claves clásico (ECDH, RSA)"},
	{"RSA key exchange (no forward secrecy)", "Troca de chaves RSA (sem forward secrecy)", "Intercambio de claves RSA (sin forward secrecy)"},
	{"Classical certificates (RSA, ECDSA)", "Certificados clássicos (RSA, ECDSA)", "Certificados clásicos (RSA, ECDSA)"},
	{"Certificate lifetime", "Validade dos certificados", "Vigencia de los certificados"},
	{"TLS 1.0 and 1.1", "TLS 1.0 e 1.1", "TLS 1.0 y 1.1"},
	{"CNSA 2.0 (US national security systems)", "CNSA 2.0 (segurança nacional dos EUA)", "CNSA 2.0 (seguridad nacional de EE. UU.)"},
	{"No connection could be tested.", "Nenhuma conexão pôde ser testada.", "No se pudo probar ninguna conexión."},
	{"All %d tested connections already use ML-KEM.", "Todas as %d conexões testadas já usam ML-KEM.", "Las %d conexiones probadas ya usan ML-KEM."},
	{"%d of %d tested connections still use classical key exchange. Traffic recorded today can be decrypted once a large quantum computer exists, whatever the date.", "%d de %d conexões testadas ainda usam troca de chaves clássica. O tráfego gravado hoje poderá ser decifrado quando existir um grande computador quântico, seja qual for a data.", "%d de %d conexiones probadas todavía usan intercambio de claves clásico. El tráfico grabado hoy podrá descifrarse cuando exista una gran computadora cuántica, sea cual sea la fecha."},
	{"Allowed on %s. Breaking the one certificate key later opens every recorded session that used it.", "Permitida em %s. Quebrar essa única chave de certificado no futuro abre todas as sessões gravadas que a usaram.", "Permitido en %s. Romper esa única clave de certificado en el futuro abre todas las sesiones grabadas que la usaron."},
	{"Not offered on the tested web servers.", "Não oferecida nos servidores web testados.", "No se ofrece en los servidores web probados."},
	{"Every certificate found is signed with a classical algorithm, like everyone's. Public CAs can't issue ML-DSA certificates for browsers yet, so the move will be a renewal once they can.", "Todos os certificados encontrados são assinados com um algoritmo clássico, como os de todo mundo. As CAs públicas ainda não emitem certificados ML-DSA para navegadores; a mudança será uma renovação quando puderem.", "Todos los certificados encontrados están firmados con un algoritmo clásico, como los de todos. Las CA públicas todavía no emiten certificados ML-DSA para navegadores; el cambio será una renovación cuando puedan."},
	{"Certificates over 100 days on %s. Automate renewal before March 2027.", "Certificados com mais de 100 dias em %s. Automatize a renovação antes de março de 2027.", "Certificados de más de 100 días en %s. Automatice la renovación antes de marzo de 2027."},
	{"Certificates found are 100 days or shorter, so renewal is likely already automated.", "Os certificados encontrados têm 100 dias ou menos, então a renovação provavelmente já é automática.", "Los certificados encontrados tienen 100 días o menos, así que la renovación probablemente ya está automatizada."},
	{"Still accepted on %s. These versions were deprecated in 2021.", "Ainda aceitos em %s. Essas versões foram descontinuadas em 2021.", "Todavía aceptadas en %s. Estas versiones se retiraron en 2021."},
	{"The website accepts ML-KEM-1024. Only matters if you sell to US national security systems.", "O site aceita ML-KEM-1024. Só importa se você vende para sistemas de segurança nacional dos EUA.", "El sitio acepta ML-KEM-1024. Solo importa si vende a sistemas de seguridad nacional de EE. UU."},
	{"The website doesn't accept ML-KEM-1024. Only matters if you sell to US national security systems.", "O site não aceita ML-KEM-1024. Só importa se você vende para sistemas de segurança nacional dos EUA.", "El sitio no acepta ML-KEM-1024. Solo importa si vende a sistemas de seguridad nacional de EE. UU."},
	{"%s and %d more", "%s e mais %d", "%s y %d más"},
	{"Quantum-vulnerable key establishment deprecated", "Troca de chaves clássica passa a ser desaconselhada", "El intercambio de claves clásico pasa a estar desaconsejado"},
	{"High-risk systems in the EU moved to post-quantum", "Sistemas de alto risco na UE já devem usar criptografia pós-quântica", "Los sistemas de alto riesgo en la UE ya deben usar cifrado poscuántico"},
	{"Disallowed for US federal use", "Proibido para uso federal nos EUA", "Prohibido para uso federal en EE. UU."},
	{"RSA deprecated", "RSA passa a ser desaconselhado", "RSA pasa a estar desaconsejado"},
	{"RSA disallowed", "RSA proibido", "RSA prohibido"},
	{"RSA-2048 and P-256 signatures deprecated", "Assinaturas RSA-2048 e P-256 passam a ser desaconselhadas", "Las firmas RSA-2048 y P-256 pasan a estar desaconsejadas"},
	{"Public TLS certificates limited to 200 days", "Certificados TLS públicos limitados a 200 dias", "Certificados TLS públicos limitados a 200 días"},
	{"Limited to 100 days", "Limitados a 100 dias", "Limitados a 100 días"},
	{"Limited to 47 days", "Limitados a 47 dias", "Limitados a 47 días"},
	{"TLS 1.0 and 1.1 deprecated", "TLS 1.0 e 1.1 oficialmente aposentados", "TLS 1.0 y 1.1 retirados oficialmente"},
	{"Web servers and cloud services support and prefer ML-KEM-1024", "Servidores web e serviços em nuvem suportam e preferem ML-KEM-1024", "Servidores web y servicios en la nube admiten y prefieren ML-KEM-1024"},
	{"ML-KEM-1024 only", "Somente ML-KEM-1024", "Solo ML-KEM-1024"},

	// section titles
	{"Website (HTTPS)", "Site (HTTPS)", "Sitio web (HTTPS)"},
	{"Subdomains (from certificate logs)", "Subdomínios (dos registros de certificados)", "Subdominios (de los registros de certificados)"},
	{"Email (inbound SMTP)", "E-mail (SMTP de entrada)", "Correo (SMTP entrante)"},
	{"Third parties your homepage loads", "Terceiros carregados pela página inicial", "Terceros que carga la página de inicio"},
	{"DNS (DNSSEC)", "DNS (DNSSEC)", "DNS (DNSSEC)"},
	{"Crypto agility and privacy (DNS)", "Agilidade criptográfica e privacidade (DNS)", "Agilidad criptográfica y privacidad (DNS)"},
	{"Email clients (IMAP, POP3, submission)", "Clientes de e-mail (IMAP, POP3, envio)", "Clientes de correo (IMAP, POP3, envío)"},
	{"SSH", "SSH", "SSH"},
	{"Name servers: encrypted DNS (DoT)", "Servidores de nomes: DNS criptografado (DoT)", "Servidores de nombres: DNS cifrado (DoT)"},
	{"Other TLS services", "Outros serviços TLS", "Otros servicios TLS"},
	{"Time server (NTS)", "Servidor de horário (NTS)", "Servidor de hora (NTS)"},
	{"DNS resolver (DoT, DoH)", "Resolvedor DNS (DoT, DoH)", "Resolutor DNS (DoT, DoH)"},
}

var (
	trExact    = map[string]tr{}
	trPatterns []struct {
		re *regexp.Regexp
		t  tr
	}
	reVerb = regexp.MustCompile(`%[ds]`)
)

func init() {
	for _, t := range catalog {
		if !reVerb.MatchString(t.en) {
			trExact[t.en] = t
			continue
		}
		parts := reVerb.Split(t.en, -1)
		verbs := reVerb.FindAllString(t.en, -1)
		var b strings.Builder
		b.WriteString("^")
		for i, p := range parts {
			b.WriteString(regexp.QuoteMeta(p))
			if i < len(verbs) {
				if verbs[i] == "%d" {
					b.WriteString(`(\d+)`)
				} else {
					b.WriteString(`(.+?)`)
				}
			}
		}
		b.WriteString("$")
		trPatterns = append(trPatterns, struct {
			re *regexp.Regexp
			t  tr
		}{regexp.MustCompile(b.String()), t})
	}
}

// T translates one English string, keeping it as is when there is no entry.
func T(lang, s string) string {
	if lang != "pt" && lang != "es" || s == "" {
		return s
	}
	pick := func(t tr) string {
		if lang == "pt" {
			return t.pt
		}
		return t.es
	}
	if t, ok := trExact[s]; ok {
		return pick(t)
	}
	for _, p := range trPatterns {
		m := p.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		out, i := pick(p.t), 1
		out = reVerb.ReplaceAllStringFunc(out, func(string) string {
			v := ""
			if i < len(m) {
				v = T(lang, m[i]) // inner parts may have their own entry
			}
			i++
			return v
		})
		return out
	}
	return s
}

// localize returns a copy of r with its business layer in lang. The
// sections' findings and fixes stay in English.
func localize(r *Report, lang string) *Report {
	if lang != "pt" && lang != "es" {
		return r
	}
	c := *r
	c.Headline = T(lang, r.Headline)
	c.Summary = r.Summary
	c.Summary.RiskLabel = T(lang, r.Summary.RiskLabel)
	c.Summary.Headline = T(lang, r.Summary.Headline)
	c.Summary.Impact = mapT(lang, r.Summary.Impact)
	c.Summary.Good = mapT(lang, r.Summary.Good)
	c.Sections = append([]Section(nil), r.Sections...)
	for i := range c.Sections {
		c.Sections[i].Title = T(lang, c.Sections[i].Title)
	}
	c.Actions = append([]Action(nil), r.Actions...)
	for i := range c.Actions {
		a := &c.Actions[i]
		a.Title, a.Owner, a.Effort = T(lang, a.Title), T(lang, a.Owner), T(lang, a.Effort)
	}
	c.Suppliers = append([]Supplier(nil), r.Suppliers...)
	for i := range c.Suppliers {
		c.Suppliers[i].Role = T(lang, c.Suppliers[i].Role)
	}
	c.Compliance = append([]ComplianceItem(nil), r.Compliance...)
	for i := range c.Compliance {
		x := &c.Compliance[i]
		x.Framework, x.Requirement, x.Note = T(lang, x.Framework), T(lang, x.Requirement), T(lang, x.Note)
	}
	c.Deadlines = append([]Deadline(nil), r.Deadlines...)
	for i := range c.Deadlines {
		d := &c.Deadlines[i]
		d.Title, d.Finding = T(lang, d.Title), T(lang, d.Finding)
		d.Milestones = append([]Milestone(nil), d.Milestones...)
		for j := range d.Milestones {
			d.Milestones[j].What = T(lang, d.Milestones[j].What)
		}
	}
	c.Lang = lang
	return &c
}

func mapT(lang string, xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = T(lang, x)
	}
	return out
}

// actionTitles name each kind of fix in a few plain words, for the
// executive summary, the one-page report and ticket titles.
var actionTitles = map[string]string{
	"note":      "Worth knowing",
	"hsts":      "Turn on HSTS so browsers always use HTTPS",
	"oldtls":    "Turn off TLS 1.0 and 1.1",
	"rsakex":    "Turn off RSA key exchange",
	"certlife":  "Automate certificate renewal",
	"certchain": "Fix the certificate chain",
	"quic":      "Turn on post-quantum encryption for HTTP/3",
	"mtasts":    "Stop attackers stripping email encryption (MTA-STS)",
	"dnssec":    "Sign your DNS (DNSSEC)",
	"dnssecfix": "Fix DNSSEC weaknesses",
	"caa":       "Say which certificate authorities may issue for you (CAA)",
	"httpsrr":   "Publish an HTTPS DNS record",
	"ech":       "Hide which site visitors connect to (ECH)",
	"kexweb":    "Turn on post-quantum encryption on your web servers",
	"kexmail":   "Turn on post-quantum encryption for incoming email",
	"kexthird":  "Ask the outside services on your homepage to turn on post-quantum encryption",
	"kexother":  "Turn on post-quantum encryption on your other services",
}
