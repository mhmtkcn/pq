// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// Portuguese (Brazil), Spanish (Latin America), Turkish and French for the business layer of
// a report: the executive summary, risk, owners and effort, action titles,
// suppliers, regulations, deadlines and section titles. The engineering
// detail (findings and config fixes) stays in English.
//
// The checker always produces English; localize translates a copy of the
// report when a page asks for ?lang=pt, es, tr or fr. Entries are exact
// strings, or patterns where %d and %s stand for numbers and text that are
// carried over.

import (
	"regexp"
	"slices"
	"strings"
)

var languages = []string{"en", "pt", "es", "tr", "fr"}

type tr struct{ en, pt, es, tk, fr string }

var catalog = []tr{
	{"Review public CA paths for P-256 (15 March 2027)", "Revisar cadeias públicas com AC P-256 (15 de março de 2027)", "Revisar cadenas públicas con AC P-256 (15 de marzo de 2027)", "P-256 kullanan genel sertifika zincirlerini inceleyin (15 Mart 2027)", "Vérifier les chaînes publiques avec une AC P-256 (15 mars 2027)"},
	{p256Sample, "Uma cadeia local de %s inclui uma AC P-256. Verifique a cadeia do Chrome Root Store antes de 15 de março de 2027. Impacto no navegador não confirmado.", "Una cadena local de %s incluye una AC P-256. Revise la cadena de Chrome Root Store antes del 15 de marzo de 2027. El impacto en el navegador no está confirmado.", "%s için yerel bir zincirde P-256 sertifika yetkilisi var. 15 Mart 2027 öncesinde Chrome Root Store zincirini kontrol edin. Tarayıcıya etkisi belirsiz.", "Un chemin local pour %s inclut une AC P-256. Vérifiez le chemin du Chrome Root Store avant le 15 mars 2027. Impact sur le navigateur non confirmé."},
	{"The sampled services used post-quantum key exchange.", "Os serviços testados usaram troca de chaves pós-quântica.", "Los servicios evaluados usaron intercambio de claves poscuántico.", "Örneklenen hizmetler kuantum sonrası anahtar değişimi kullandı.", "Les services testés ont utilisé un échange de clés post-quantique."},
	{"Incomplete assessment. Missing evidence prevents a reliable grade.", "Avaliação incompleta. Faltam dados para uma nota confiável.", "Evaluación incompleta. Faltan datos para una calificación fiable.", "Değerlendirme eksik. Güvenilir bir not için yeterli veri yok.", "Évaluation incomplète. Les données ne suffisent pas pour attribuer une note fiable."},
	{"Unverified", "Não verificado", "Sin verificar", "Doğrulanmadı", "Non vérifié"},
	{"The tested web connections used post-quantum key exchange.", "As conexões web testadas usaram troca de chaves pós-quântica.", "Las conexiones web evaluadas usaron intercambio de claves poscuántico.", "Test edilen web bağlantıları kuantum sonrası anahtar değişimi kullandı.", "Les connexions web testées ont utilisé un échange de clés post-quantique."},
	{"The sampled mail connections used post-quantum key exchange.", "As conexões de e-mail testadas usaram troca de chaves pós-quântica.", "Las conexiones de correo evaluadas usaron intercambio de claves poscuántico.", "Test edilen e-posta bağlantıları kuantum sonrası anahtar değişimi kullandı.", "Les connexions de messagerie testées ont utilisé un échange de clés post-quantique."},
	// overall headlines
	{"We couldn't reach any service on this domain that uses TLS.", "Não conseguimos acessar nenhum serviço deste domínio que use TLS.", "No pudimos acceder a ningún servicio de este dominio que use TLS.", "Bu alan adında TLS kullanan hiçbir hizmete ulaşamadık.", "Nous n'avons pu joindre aucun service utilisant TLS sur ce domaine."},
	{"Traffic to this domain is protected with post-quantum key exchange.", "O tráfego deste domínio está protegido com troca de chaves pós-quântica.", "El tráfico de este dominio está protegido con intercambio de claves poscuántico.", "Bu alan adına giden trafik kuantuma dayanıklı anahtar değişimiyle korunuyor.", "Le trafic vers ce domaine est protégé par un échange de clés post-quantique."},
	{"Traffic to this domain uses classical key exchange only. It could be recorded today and decrypted later.", "O tráfego deste domínio usa apenas troca de chaves clássica. Pode ser gravado hoje e decifrado depois.", "El tráfico de este dominio usa solo intercambio de claves clásico. Puede grabarse hoy y descifrarse más adelante.", "Bu alan adına giden trafik yalnızca klasik anahtar değişimi kullanıyor. Bugün kaydedilip ileride çözülebilir.", "Le trafic vers ce domaine n'utilise qu'un échange de clés classique. Il peut être enregistré aujourd'hui et déchiffré plus tard."},
	{"Some services use post-quantum key exchange, others don't yet.", "Alguns serviços usam troca de chaves pós-quântica; outros ainda não.", "Algunos servicios usan intercambio de claves poscuántico; otros todavía no.", "Bazı hizmetler kuantuma dayanıklı anahtar değişimi kullanıyor, bazıları henüz kullanmıyor.", "Certains services utilisent un échange de clés post-quantique, d'autres pas encore."},

	// risk
	{"Low", "Baixo", "Bajo", "Düşük", "Faible"}, {"Moderate", "Moderado", "Moderado", "Orta", "Modéré"}, {"High", "Alto", "Alto", "Yüksek", "Élevé"}, {"Critical", "Crítico", "Crítico", "Kritik", "Critique"},
	{"Well prepared. Your customers' traffic is protected against harvest-now, decrypt-later attacks.", "Bem preparado. O tráfego dos seus clientes está protegido contra quem grava dados hoje para decifrá-los no futuro.", "Bien preparado. El tráfico de sus clientes está protegido contra quienes graban datos hoy para descifrarlos en el futuro.", "İyi hazırlanmış. Müşterilerinizin trafiği, verileri bugün kaydedip ileride çözmeyi hedefleyenlere karşı korunuyor.", "Bien préparé. Le trafic de vos clients est protégé contre ceux qui enregistrent les données aujourd'hui pour les déchiffrer plus tard."},
	{"Mostly prepared. The main services are protected; a few secondary ones still need work.", "Quase pronto. Os serviços principais estão protegidos; alguns secundários ainda precisam de ajustes.", "Casi listo. Los servicios principales están protegidos; algunos secundarios todavía necesitan trabajo.", "Büyük ölçüde hazır. Ana hizmetler korunuyor; birkaç ikincil hizmette hâlâ yapılacak iş var.", "Presque prêt. Les services principaux sont protégés ; quelques services secondaires restent à traiter."},
	{"Exposed. Some important traffic can be recorded now and decrypted later.", "Exposto. Parte do tráfego importante pode ser gravada agora e decifrada depois.", "Expuesto. Parte del tráfico importante puede grabarse ahora y descifrarse después.", "Açıkta. Önemli trafiğin bir kısmı bugün kaydedilip ileride çözülebilir.", "Exposé. Une partie du trafic important peut être enregistrée maintenant et déchiffrée plus tard."},
	{"Highly exposed. The website itself uses encryption that a future quantum computer can break.", "Muito exposto. O próprio site usa criptografia que um futuro computador quântico pode quebrar.", "Muy expuesto. El propio sitio web usa cifrado que una futura computadora cuántica puede romper.", "Ciddi biçimde açıkta. Web sitesinin kendisi, gelecekteki bir kuantum bilgisayarın kırabileceği şifreleme kullanıyor.", "Très exposé. Le site web lui-même utilise un chiffrement qu'un futur ordinateur quantique pourra casser."},
	{"Customer traffic to your website can be recorded today and decrypted once quantum computers are strong enough: logins, form data, session cookies.", "O tráfego dos clientes no seu site pode ser gravado hoje e decifrado quando os computadores quânticos forem fortes o suficiente: logins, dados de formulários, cookies de sessão.", "El tráfico de los clientes en su sitio puede grabarse hoy y descifrarse cuando las computadoras cuánticas sean lo bastante potentes: inicios de sesión, datos de formularios, cookies de sesión.", "Müşterilerinizin web sitenizle olan trafiği bugün kaydedilip kuantum bilgisayarlar yeterince güçlendiğinde çözülebilir: oturum açma bilgileri, form verileri, oturum çerezleri.", "Le trafic de vos clients vers votre site peut être enregistré aujourd'hui et déchiffré lorsque les ordinateurs quantiques seront assez puissants : identifiants, données de formulaires, cookies de session."},
	{"Email arriving at your company is protected with classical encryption only, so contracts, invoices and password resets sent to you could be read later.", "Os e-mails que chegam à sua empresa usam apenas criptografia clássica, então contratos, faturas e redefinições de senha enviados a vocês podem ser lidos no futuro.", "El correo que llega a su empresa usa solo cifrado clásico, así que contratos, facturas y restablecimientos de contraseña podrían leerse en el futuro.", "Şirketinize gelen e-postalar yalnızca klasik şifrelemeyle korunuyor; size gönderilen sözleşmeler, faturalar ve parola sıfırlama iletileri ileride okunabilir.", "Les e-mails reçus par votre entreprise ne sont protégés que par un chiffrement classique : contrats, factures et réinitialisations de mot de passe pourraient être lus plus tard."},
	{"%d of your subdomains (often logins, APIs or portals) still use classical encryption.", "%d dos seus subdomínios (muitas vezes logins, APIs ou portais) ainda usam criptografia clássica.", "%d de sus subdominios (a menudo inicios de sesión, APIs o portales) todavía usan cifrado clásico.", "Alt alan adlarınızdan %d tanesi (çoğunlukla giriş sayfaları, API'ler veya portallar) hâlâ klasik şifreleme kullanıyor.", "%d de vos sous-domaines (souvent des pages de connexion, des API ou des portails) utilisent encore un chiffrement classique."},
	{"%d other services (email apps, remote access, directory or IoT ports) still use classical encryption.", "%d outros serviços (apps de e-mail, acesso remoto, diretório ou portas de IoT) ainda usam criptografia clássica.", "%d servicios más (apps de correo, acceso remoto, directorio o puertos IoT) todavía usan cifrado clásico.", "%d başka hizmet (e-posta uygulamaları, uzaktan erişim, dizin veya IoT portları) hâlâ klasik şifreleme kullanıyor.", "%d autres services (messagerie, accès distant, annuaire ou ports IoT) utilisent encore un chiffrement classique."},
	{"Nothing forces other mail servers to encrypt email to you, so an attacker on the network could read it in the clear, quantum computer or not.", "Nada obriga outros servidores a criptografar os e-mails enviados a vocês, então um atacante na rede poderia lê-los em texto puro, com ou sem computador quântico.", "Nada obliga a otros servidores a cifrar el correo que les envían, así que un atacante en la red podría leerlo en claro, con o sin computadora cuántica.", "Diğer posta sunucularını size gönderdikleri e-postayı şifrelemeye zorlayan bir şey yok; ağdaki bir saldırgan, kuantum bilgisayar olsun olmasın, bunları açık metin olarak okuyabilir.", "Rien n'oblige les autres serveurs à chiffrer les e-mails qu'ils vous envoient : un attaquant sur le réseau pourrait les lire en clair, ordinateur quantique ou non."},
	{"%s is past its deprecation date: %s", "%s já passou da data de descontinuação: %s", "%s ya pasó su fecha de retiro: %s", "%s için son tarih geçti: %s", "%s a dépassé sa date de fin de vie : %s"},
	{"Your website already uses post-quantum encryption with every visitor whose browser supports it (current Chrome, Edge, Firefox and Safari).", "Seu site já usa criptografia pós-quântica com todo visitante cujo navegador a suporta (versões atuais do Chrome, Edge, Firefox e Safari).", "Su sitio ya usa cifrado poscuántico con cada visitante cuyo navegador lo admite (versiones actuales de Chrome, Edge, Firefox y Safari).", "Web siteniz, tarayıcısı destekleyen her ziyaretçiyle zaten kuantuma dayanıklı şifreleme kullanıyor (Chrome, Edge, Firefox ve Safari'nin güncel sürümleri).", "Votre site utilise déjà le chiffrement post-quantique avec tous les visiteurs dont le navigateur le prend en charge (versions actuelles de Chrome, Edge, Firefox et Safari)."},
	{"Email to your company arrives over post-quantum encryption.", "Os e-mails para a sua empresa chegam com criptografia pós-quântica.", "El correo para su empresa llega con cifrado poscuántico.", "Şirketinize gelen e-postalar kuantuma dayanıklı şifrelemeyle ulaşıyor.", "Les e-mails destinés à votre entreprise arrivent avec un chiffrement post-quantique."},

	// owners and effort
	{"Vendor: %s", "Fornecedor: %s", "Proveedor: %s", "Tedarikçi: %s", "Fournisseur : %s"},
	{"A setting or a support ticket", "Uma configuração ou um chamado de suporte", "Una configuración o un ticket de soporte", "Bir ayar veya destek talebi", "Un réglage ou un ticket d'assistance"},
	{"Web or infrastructure team", "Equipe de web ou infraestrutura", "Equipo de web o infraestructura", "Web veya altyapı ekibi", "Équipe web ou infrastructure"},
	{"Half a day to a sprint (TLS library upgrade)", "De meio dia a uma sprint (atualizar a biblioteca TLS)", "De medio día a un sprint (actualizar la biblioteca TLS)", "Yarım gün ile bir sprint arası (TLS kütüphanesinin güncellenmesi)", "D'une demi-journée à un sprint (mise à jour de la bibliothèque TLS)"},
	{"Ask the provider; nothing to change on your side", "Peça ao provedor; nada a mudar do seu lado", "Pídalo al proveedor; nada que cambiar de su lado", "Sağlayıcıdan isteyin; sizin tarafınızda değişiklik gerekmez", "À demander au fournisseur ; rien à changer de votre côté"},
	{"Email administrator", "Administrador de e-mail", "Administrador de correo", "E-posta yöneticisi", "Administrateur de messagerie"},
	{"Half a day (mail server and OpenSSL upgrade)", "Meio dia (atualizar o servidor de e-mail e o OpenSSL)", "Medio día (actualizar el servidor de correo y OpenSSL)", "Yarım gün (posta sunucusu ve OpenSSL güncellemesi)", "Une demi-journée (mise à jour du serveur de messagerie et d'OpenSSL)"},
	{"Marketing or web team, with the vendor", "Equipe de marketing ou web, com o fornecedor", "Equipo de marketing o web, con el proveedor", "Pazarlama veya web ekibi, tedarikçiyle birlikte", "Équipe marketing ou web, avec le fournisseur"},
	{"Vendor request, or swap the provider", "Pedido ao fornecedor ou troca de provedor", "Pedido al proveedor o cambio de proveedor", "Tedarikçiden talep edin veya sağlayıcıyı değiştirin", "Demande au fournisseur, ou changement de prestataire"},
	{"Infrastructure team", "Equipe de infraestrutura", "Equipo de infraestructura", "Altyapı ekibi", "Équipe infrastructure"},
	{"Half a day per service", "Meio dia por serviço", "Medio día por servicio", "Hizmet başına yarım gün", "Une demi-journée par service"},
	{"Under an hour (one config line)", "Menos de uma hora (uma linha de configuração)", "Menos de una hora (una línea de configuración)", "Bir saatten az (tek satırlık ayar)", "Moins d'une heure (une ligne de configuration)"},
	{"Email or DNS administrator", "Administrador de e-mail ou DNS", "Administrador de correo o DNS", "E-posta veya DNS yöneticisi", "Administrateur messagerie ou DNS"},
	{"An hour to publish, then 1 to 2 weeks in testing mode", "Uma hora para publicar, depois 1 a 2 semanas em modo de teste", "Una hora para publicar y luego 1 a 2 semanas en modo de prueba", "Yayımlamak bir saat, ardından 1-2 hafta test modu", "Une heure pour publier, puis 1 à 2 semaines en mode test"},
	{"DNS administrator", "Administrador de DNS", "Administrador de DNS", "DNS yöneticisi", "Administrateur DNS"},
	{"15 minutes at your DNS host", "15 minutos no seu provedor de DNS", "15 minutos en su proveedor de DNS", "DNS sağlayıcınızda 15 dakika", "15 minutes chez votre hébergeur DNS"},
	{"Web team or CDN", "Equipe de web ou CDN", "Equipo de web o CDN", "Web ekibi veya CDN", "Équipe web ou CDN"},
	{"A setting at most CDNs; harder on your own servers", "Uma configuração na maioria das CDNs; mais trabalhoso em servidores próprios", "Una configuración en la mayoría de las CDN; más trabajo en servidores propios", "Çoğu CDN'de tek bir ayar; kendi sunucularınızda daha zahmetli", "Un simple réglage chez la plupart des CDN ; plus difficile sur vos propres serveurs"},
	{"An hour to automate renewals", "Uma hora para automatizar a renovação", "Una hora para automatizar la renovación", "Yenilemeyi otomatikleştirmek için bir saat", "Une heure pour automatiser les renouvellements"},
	{"IT team", "Equipe de TI", "Equipo de TI", "BT ekibi", "Équipe informatique"},

	// action titles
	{"Worth knowing", "Bom saber", "Conviene saber", "Bilmekte fayda var", "Bon à savoir"},
	{"Turn on HSTS so browsers always use HTTPS", "Ativar o HSTS para que os navegadores sempre usem HTTPS", "Activar HSTS para que los navegadores siempre usen HTTPS", "Tarayıcıların her zaman HTTPS kullanması için HSTS'yi açın", "Activer HSTS pour que les navigateurs utilisent toujours HTTPS"},
	{"Turn off TLS 1.0 and 1.1", "Desativar o TLS 1.0 e 1.1", "Desactivar TLS 1.0 y 1.1", "TLS 1.0 ve 1.1'i kapatın", "Désactiver TLS 1.0 et 1.1"},
	{"Turn off RSA key exchange", "Desativar a troca de chaves RSA", "Desactivar el intercambio de claves RSA", "RSA anahtar değişimini kapatın", "Désactiver l'échange de clés RSA"},
	{"Automate certificate renewal", "Automatizar a renovação de certificados", "Automatizar la renovación de certificados", "Sertifika yenilemeyi otomatikleştirin", "Automatiser le renouvellement des certificats"},
	{"Stop reusing encryption keys between connections", "Parar de reutilizar chaves de criptografia entre conexões", "Dejar de reutilizar claves de cifrado entre conexiones", "Bağlantılar arasında aynı şifreleme anahtarını kullanmayı bırakın", "Ne plus réutiliser les clés de chiffrement d'une connexion à l'autre"},
	{impactKeyReuse, "Seu site reutiliza a mesma chave de criptografia em muitas conexões. Quem descobrir essa chave consegue decifrar de uma vez muitas sessões gravadas, e não apenas uma.", "Su sitio web reutiliza la misma clave de cifrado en muchas conexiones. Quien obtenga esa clave podrá descifrar de una vez muchas sesiones grabadas, no solo una.", "Web siteniz aynı şifreleme anahtarını birçok bağlantıda kullanıyor. Bu anahtarı ele geçiren biri, kaydedilmiş oturumların yalnızca birini değil, birçoğunu birden çözebilir.", "Votre site réutilise la même clé de chiffrement pour de nombreuses connexions. Qui récupère cette clé peut déchiffrer d'un coup de nombreuses sessions enregistrées, et pas une seule."},
	{"Switch certificate chain before Chrome and Edge block it (15 March 2027)", "Trocar a cadeia de certificados antes que o Chrome e o Edge a bloqueiem (15 de março de 2027)", "Cambiar la cadena de certificados antes de que Chrome y Edge la bloqueen (15 de marzo de 2027)", "Chrome ve Edge engellemeden önce sertifika zincirini değiştirin (15 Mart 2027)", "Changer de chaîne de certificats avant que Chrome et Edge ne la bloquent (15 mars 2027)"},
	{"Web team, or your CDN or certificate provider", "Equipe de web, ou sua CDN ou fornecedor de certificados", "Equipo web, o su CDN o proveedor de certificados", "Web ekibi ya da CDN veya sertifika sağlayıcınız", "Équipe web, ou votre CDN ou fournisseur de certificats"},
	{"One certificate reissue; a setting at most CDNs", "Uma reemissão do certificado; na maioria das CDNs, uma configuração", "Una reemisión del certificado; en la mayoría de las CDN, un ajuste", "Sertifikanın bir kez yeniden düzenlenmesi; çoğu CDN'de tek bir ayar", "Une réémission du certificat ; un simple réglage chez la plupart des CDN"},
	{"Chrome and Edge: certificate authorities with P-256 keys", "Chrome e Edge: autoridades certificadoras com chaves P-256", "Chrome y Edge: autoridades de certificación con claves P-256", "Chrome ve Edge: P-256 anahtarlı sertifika yetkilileri", "Chrome et Edge : autorités de certification à clés P-256"},
	{"Chrome and Edge stop trusting certificate authorities with P-256 keys", "Chrome e Edge deixam de confiar em autoridades certificadoras com chaves P-256", "Chrome y Edge dejan de confiar en las autoridades de certificación con claves P-256", "Chrome ve Edge, P-256 anahtarlı sertifika yetkililerine güvenmeyi bırakıyor", "Chrome et Edge cessent de faire confiance aux autorités de certification à clés P-256"},
	{"Chrome and Edge announcements, December 2026", "Anúncios do Chrome e do Edge, dezembro de 2026", "Anuncios de Chrome y Edge, diciembre de 2026", "Chrome ve Edge duyuruları, Aralık 2026", "Annonces de Chrome et Edge, décembre 2026"},
	{"The certificate on %s was issued through a certificate authority with a P-256 key. From 15 March 2027, Chrome and Edge plan to show visitors a full-page warning instead of the site.", "O certificado de %s foi emitido por uma autoridade certificadora com chave P-256. A partir de 15 de março de 2027, o Chrome e o Edge planejam mostrar aos visitantes um aviso de página inteira no lugar do site.", "El certificado de %s fue emitido a través de una autoridad de certificación con clave P-256. A partir del 15 de marzo de 2027, Chrome y Edge prevén mostrar a los visitantes una advertencia a pantalla completa en lugar del sitio.", "%s sertifikası, P-256 anahtarlı bir sertifika yetkilisi üzerinden düzenlenmiş. 15 Mart 2027'den itibaren Chrome ve Edge, ziyaretçilere site yerine tam sayfa bir uyarı göstermeyi planlıyor.", "Le certificat de %s a été émis via une autorité de certification à clé P-256. À partir du 15 mars 2027, Chrome et Edge prévoient d'afficher aux visiteurs un avertissement pleine page à la place du site."},
	{"Fix the certificate chain", "Corrigir a cadeia de certificados", "Corregir la cadena de certificados", "Sertifika zincirini düzeltin", "Corriger la chaîne de certificats"},
	{"Turn on post-quantum encryption for HTTP/3", "Ativar criptografia pós-quântica no HTTP/3", "Activar cifrado poscuántico en HTTP/3", "HTTP/3 için kuantuma dayanıklı şifrelemeyi açın", "Activer le chiffrement post-quantique pour HTTP/3"},
	{"Stop attackers stripping email encryption (MTA-STS)", "Tornar obrigatória a criptografia dos e-mails recebidos (MTA-STS)", "Hacer obligatorio el cifrado del correo entrante (MTA-STS)", "Gelen e-postalarda şifrelemeyi zorunlu kılın (MTA-STS)", "Rendre obligatoire le chiffrement des e-mails entrants (MTA-STS)"},
	{"Sign your DNS (DNSSEC)", "Assinar o seu DNS (DNSSEC)", "Firmar su DNS (DNSSEC)", "DNS kayıtlarınızı imzalayın (DNSSEC)", "Signer votre DNS (DNSSEC)"},
	{"Fix DNSSEC weaknesses", "Corrigir pontos fracos do DNSSEC", "Corregir debilidades de DNSSEC", "DNSSEC'teki zayıflıkları giderin", "Corriger les faiblesses de DNSSEC"},
	{"Say which certificate authorities may issue for you (CAA)", "Definir quais autoridades certificadoras podem emitir para você (CAA)", "Indicar qué autoridades certificadoras pueden emitir para usted (CAA)", "Sizin adınıza hangi sertifika otoritelerinin sertifika verebileceğini belirleyin (CAA)", "Indiquer quelles autorités de certification peuvent émettre pour vous (CAA)"},
	{"Publish an HTTPS DNS record", "Publicar um registro DNS do tipo HTTPS", "Publicar un registro DNS de tipo HTTPS", "HTTPS türünde bir DNS kaydı yayımlayın", "Publier un enregistrement DNS de type HTTPS"},
	{"Hide which site visitors connect to (ECH)", "Ocultar a qual site os visitantes se conectam (ECH)", "Ocultar a qué sitio se conectan los visitantes (ECH)", "Ziyaretçilerin hangi siteye bağlandığını gizleyin (ECH)", "Masquer le site auquel les visiteurs se connectent (ECH)"},
	{"Turn on post-quantum encryption on your web servers", "Ativar criptografia pós-quântica nos seus servidores web", "Activar cifrado poscuántico en sus servidores web", "Web sunucularınızda kuantuma dayanıklı şifrelemeyi açın", "Activer le chiffrement post-quantique sur vos serveurs web"},
	{"Turn on post-quantum encryption for incoming email", "Ativar criptografia pós-quântica no e-mail recebido", "Activar cifrado poscuántico en el correo entrante", "Gelen e-postalar için kuantuma dayanıklı şifrelemeyi açın", "Activer le chiffrement post-quantique pour les e-mails entrants"},
	{"Ask the outside services on your homepage to turn on post-quantum encryption", "Pedir aos serviços externos da sua página inicial que ativem criptografia pós-quântica", "Pedir a los servicios externos de su página de inicio que activen cifrado poscuántico", "Ana sayfanızdaki dış hizmetlerden kuantuma dayanıklı şifrelemeyi açmalarını isteyin", "Demander aux services externes de votre page d'accueil d'activer le chiffrement post-quantique"},
	{"Turn on post-quantum encryption on your other services", "Ativar criptografia pós-quântica nos seus outros serviços", "Activar cifrado poscuántico en sus otros servicios", "Diğer hizmetlerinizde kuantuma dayanıklı şifrelemeyi açın", "Activer le chiffrement post-quantique sur vos autres services"},

	// suppliers
	{"CDN / TLS for your website", "CDN / TLS do seu site", "CDN / TLS de su sitio", "Web sitenizin CDN / TLS hizmeti", "CDN / TLS de votre site web"},
	{"Inbound email", "E-mail recebido", "Correo entrante", "Gelen e-posta", "E-mails entrants"},
	{"Loaded by your homepage", "Carregado pela sua página inicial", "Cargado por su página de inicio", "Ana sayfanızın yüklediği hizmet", "Chargé par votre page d'accueil"},
	{"DNS hosting", "Hospedagem de DNS", "Alojamiento de DNS", "DNS barındırma", "Hébergement DNS"},

	// regulations
	{"EU PQC roadmap", "Roteiro PQC da UE", "Hoja de ruta PQC de la UE", "AB PQC yol haritası", "Feuille de route PQC de l'UE"},
	{"Move off quantum-vulnerable key establishment (deprecated after 2030, disallowed after 2035)", "Deixar de usar troca de chaves vulnerável a computadores quânticos (desaconselhada após 2030, proibida após 2035)", "Dejar de usar el intercambio de claves vulnerable a computadoras cuánticas (desaconsejado después de 2030, prohibido después de 2035)", "Kuantum bilgisayarlara karşı savunmasız anahtar değişimini bırakın (2030'dan sonra önerilmiyor, 2035'ten sonra yasak)", "Abandonner l'échange de clés vulnérable aux ordinateurs quantiques (déconseillé après 2030, interdit après 2035)"},
	{"Every tested connection already uses ML-KEM.", "Todas as conexões testadas já usam ML-KEM.", "Todas las conexiones probadas ya usan ML-KEM.", "Test edilen tüm bağlantılar zaten ML-KEM kullanıyor.", "Toutes les connexions testées utilisent déjà ML-KEM."},
	{"%d tested connections still use classical key exchange.", "%d conexões testadas ainda usam troca de chaves clássica.", "%d conexiones probadas todavía usan intercambio de claves clásico.", "Test edilen %d bağlantı hâlâ klasik anahtar değişimi kullanıyor.", "%d connexions testées utilisent encore un échange de clés classique."},
	{"Start the transition by end of 2026; high-risk systems by end of 2030", "Iniciar a transição até o fim de 2026; sistemas de alto risco até o fim de 2030", "Iniciar la transición antes de fines de 2026; sistemas de alto riesgo antes de fines de 2030", "Geçişe 2026 sonuna kadar başlayın; yüksek riskli sistemleri 2030 sonuna kadar tamamlayın", "Lancer la transition d'ici fin 2026 ; systèmes à haut risque d'ici fin 2030"},
	{"Public-facing TLS is usually one of the first systems in scope. Keep this report and the CBOM as evidence of where you stand.", "O TLS exposto ao público costuma ser um dos primeiros sistemas incluídos. Guarde este relatório e o CBOM como evidência da sua situação.", "El TLS expuesto al público suele ser uno de los primeros sistemas incluidos. Guarde este informe y el CBOM como evidencia de su situación.", "Dışa açık TLS genellikle kapsama ilk giren sistemlerden biridir. Bu raporu ve CBOM'u mevcut durumunuzun kanıtı olarak saklayın.", "Le TLS exposé au public fait généralement partie des premiers systèmes concernés. Conservez ce rapport et le CBOM comme preuve de votre situation."},
	{"Req. 4.2.1: strong cryptography for cardholder data in transit; Req. 12.3.3: annual review of cipher suites and protocols in use", "Req. 4.2.1: criptografia forte para dados de cartão em trânsito; Req. 12.3.3: revisão anual das suítes de cifra e protocolos em uso", "Req. 4.2.1: criptografía robusta para datos de tarjetas en tránsito; Req. 12.3.3: revisión anual de los conjuntos de cifrado y protocolos en uso", "Madde 4.2.1: aktarım hâlindeki kart sahibi verileri için güçlü kriptografi; Madde 12.3.3: kullanılan şifre takımlarının ve protokollerin yıllık gözden geçirilmesi", "Exig. 4.2.1 : cryptographie robuste pour les données de titulaires de carte en transit ; Exig. 12.3.3 : revue annuelle des suites de chiffrement et protocoles utilisés"},
	{"No TLS 1.0/1.1 found. The CBOM export is a ready-made inventory for the 12.3.3 review.", "Nenhum TLS 1.0/1.1 encontrado. O CBOM exportado é um inventário pronto para a revisão 12.3.3.", "No se encontró TLS 1.0/1.1. El CBOM exportado es un inventario listo para la revisión 12.3.3.", "TLS 1.0/1.1 bulunmadı. Dışa aktarılan CBOM, 12.3.3 gözden geçirmesi için hazır bir envanterdir.", "Aucun TLS 1.0/1.1 détecté. L'export CBOM constitue un inventaire prêt à l'emploi pour la revue 12.3.3."},
	{"TLS 1.0/1.1 is still accepted, which assessors treat as not strong cryptography. The CBOM export helps with the 12.3.3 inventory.", "O TLS 1.0/1.1 ainda é aceito, o que os auditores não consideram criptografia forte. O CBOM exportado ajuda no inventário 12.3.3.", "Todavía se acepta TLS 1.0/1.1, que los evaluadores no consideran criptografía robusta. El CBOM exportado ayuda con el inventario 12.3.3.", "TLS 1.0/1.1 hâlâ kabul ediliyor; denetçiler bunu güçlü kriptografi saymaz. Dışa aktarılan CBOM, 12.3.3 envanterine yardımcı olur.", "TLS 1.0/1.1 est encore accepté, ce que les auditeurs ne considèrent pas comme de la cryptographie robuste. L'export CBOM aide à établir l'inventaire 12.3.3."},
	{"RTS (EU) 2024/1774, Art. 6 and 7: encryption policy and cryptographic controls, kept up to date with developments in cryptanalysis", "RTS (UE) 2024/1774, art. 6 e 7: política de criptografia e controles criptográficos, atualizados conforme a evolução da criptoanálise", "RTS (UE) 2024/1774, art. 6 y 7: política de cifrado y controles criptográficos, actualizados según la evolución del criptoanálisis", "RTS (AB) 2024/1774, Madde 6 ve 7: kriptanalizdeki gelişmelere göre güncel tutulan şifreleme politikası ve kriptografik kontroller", "RTS (UE) 2024/1774, art. 6 et 7 : politique de chiffrement et contrôles cryptographiques, tenus à jour selon l'évolution de la cryptanalyse"},
	{"For EU financial entities. A dated report, the deadlines view and the CBOM show that quantum risk is being tracked.", "Para entidades financeiras da UE. Um relatório com data, a lista de prazos e o CBOM comprovam que o risco quântico está sendo acompanhado.", "Para entidades financieras de la UE. Un informe con fecha, la lista de plazos y el CBOM demuestran que se le da seguimiento al riesgo cuántico.", "AB'deki finans kuruluşları için. Tarihli bir rapor, son tarihler listesi ve CBOM, kuantum riskinin izlendiğini gösterir.", "Pour les entités financières de l'UE. Un rapport daté, la liste des échéances et le CBOM montrent que le risque quantique est suivi."},
	{"Art. 21(2)(h): policies and procedures on cryptography and encryption", "Art. 21(2)(h): políticas e procedimentos de criptografia e cifragem", "Art. 21(2)(h): políticas y procedimientos de criptografía y cifrado", "Madde 21(2)(h): kriptografi ve şifrelemeye ilişkin politika ve prosedürler", "Art. 21(2)(h) : politiques et procédures relatives à la cryptographie et au chiffrement"},
	{"For essential and important entities in the EU. Use the fix list as the action plan behind your cryptography policy.", "Para entidades essenciais e importantes da UE. Use a lista de correções como plano de ação da sua política de criptografia.", "Para entidades esenciales e importantes de la UE. Use la lista de correcciones como plan de acción de su política de criptografía.", "AB'deki temel ve önemli kuruluşlar için. Düzeltme listesini kriptografi politikanızın eylem planı olarak kullanın.", "Pour les entités essentielles et importantes de l'UE. Utilisez la liste de correctifs comme plan d'action de votre politique de cryptographie."},
	{"US national security systems: web servers and cloud services prefer ML-KEM-1024 now, use it exclusively by 2033", "Sistemas de segurança nacional dos EUA: servidores web e serviços em nuvem devem preferir ML-KEM-1024 agora e usá-lo exclusivamente até 2033", "Sistemas de seguridad nacional de EE. UU.: servidores web y servicios en la nube deben preferir ML-KEM-1024 ahora y usarlo en exclusiva antes de 2033", "ABD ulusal güvenlik sistemleri: web sunucuları ve bulut hizmetleri şimdiden ML-KEM-1024'ü tercih etmeli, 2033'e kadar yalnızca onu kullanmalı", "Systèmes de sécurité nationale américains : les serveurs web et services cloud doivent privilégier ML-KEM-1024 dès maintenant et l'utiliser exclusivement d'ici 2033"},
	{"The website accepts ML-KEM-1024.", "O site aceita ML-KEM-1024.", "El sitio acepta ML-KEM-1024.", "Web sitesi ML-KEM-1024'ü kabul ediyor.", "Le site accepte ML-KEM-1024."},
	{"Only relevant if you supply US national security systems. The website doesn't accept ML-KEM-1024 yet.", "Só é relevante se você fornece para sistemas de segurança nacional dos EUA. O site ainda não aceita ML-KEM-1024.", "Solo es relevante si provee a sistemas de seguridad nacional de EE. UU. El sitio todavía no acepta ML-KEM-1024.", "Yalnızca ABD ulusal güvenlik sistemlerine tedarik yapıyorsanız önemlidir. Web sitesi henüz ML-KEM-1024'ü kabul etmiyor.", "Ne vous concerne que si vous fournissez des systèmes de sécurité nationale américains. Le site n'accepte pas encore ML-KEM-1024."},

	// December 2026 NIST update
	{"Certificate authentication", "Autenticação por certificados", "Autenticación mediante certificados", "Sertifika kimlik doğrulaması", "Authentification par certificat"},
	{"Deprecated elliptic-curve cryptography", "Criptografia de curvas elípticas desaconselhada", "Criptografía de curva elíptica desaconsejada", "Kullanımı önerilmeyen eliptik eğri kriptografisi", "Cryptographie sur courbes elliptiques déconseillée"},
	{"Legacy cryptography: immediate mitigation", "Criptografia legada: mitigação imediata", "Criptografía heredada: mitigación inmediata", "Eski kriptografi: acil önlem", "Cryptographie ancienne : atténuation immédiate"},
	{"Smaller elliptic curves deprecated; migrate now", "Curvas elípticas menores desaconselhadas; migre agora", "Curvas elípticas menores desaconsejadas; migre ya", "Küçük eliptik eğriler önerilmiyor; şimdi geçiş yapın", "Petites courbes elliptiques déconseillées ; migrer maintenant"},
	{"Smaller curves disallowed for new standalone protection", "Curvas menores não permitidas para nova proteção isolada", "Curvas menores no permitidas para nueva protección independiente", "Küçük eğriler yeni bağımsız korumada kullanılamaz", "Petites courbes interdites pour une nouvelle protection autonome"},
	{"Other covered classical public-key algorithms deprecated", "Outros algoritmos clássicos abrangidos desaconselhados", "Otros algoritmos clásicos contemplados desaconsejados", "Kapsamdaki diğer klasik açık anahtar algoritmaları önerilmiyor", "Autres algorithmes classiques concernés déconseillés"},
	{"Covered classical public-key algorithms generally planned to be disallowed", "Previsão de proibição geral dos algoritmos clássicos abrangidos", "Prohibición general prevista de los algoritmos clásicos contemplados", "Kapsamdaki klasik açık anahtar algoritmalarının genel olarak yasaklanması planlanıyor", "Interdiction générale prévue des algorithmes classiques concernés"},
	{"RSA deprecated under revised NIST guidance", "RSA desaconselhado nas novas orientações do NIST", "RSA desaconsejado según las nuevas directrices del NIST", "Yeni NIST rehberinde RSA önerilmiyor", "RSA déconseillé selon les nouvelles recommandations du NIST"},
	{"RSA generally planned to be disallowed", "Previsão de proibição geral do RSA", "Prohibición general prevista de RSA", "RSA'nın genel olarak yasaklanması planlanıyor", "Interdiction générale de RSA prévue"},
	{"Review observed certificate keys and signing algorithms with your CA. A hybrid key exchange does not prove post-quantum authentication; unobserved paths remain unknown.", "Revise chaves e assinaturas com sua CA. Troca híbrida de chaves não comprova autenticação pós-quântica; caminhos não observados continuam desconhecidos.", "Revise claves y firmas con su CA. Un intercambio híbrido no demuestra autenticación poscuántica; las rutas no observadas siguen siendo desconocidas.", "Sertifika anahtarlarını ve imzaları otoritenizle inceleyin. Hibrit anahtar değişimi kuantum sonrası kimlik doğrulamasını kanıtlamaz; gözlemlenmeyen yollar bilinmiyor.", "Examinez les clés et les signatures avec votre AC. Un échange hybride ne prouve pas l’authentification post-quantique ; les chemins non observés restent inconnus."},
	{"Deprecated elliptic-curve keys or standalone key exchange observed on %s. Review migration now. Approved ML-KEM hybrid use is distinct.", "Chaves de curvas desaconselhadas ou troca isolada observada em %s. Revise a migração agora. O uso híbrido aprovado de ML-KEM é distinto.", "Claves de curvas desaconsejadas o intercambio independiente observados en %s. Revise la migración ya. El uso híbrido aprobado de ML-KEM es distinto.", "%s üzerinde önerilmeyen eliptik eğri anahtarları veya bağımsız anahtar değişimi gözlemlendi. Geçişi şimdi değerlendirin. Onaylı ML-KEM hibrit kullanımı farklıdır.", "Clés de courbes déconseillées ou échange autonome observés sur %s. Examiner la migration maintenant. L’usage hybride approuvé de ML-KEM est distinct."},
	{"Legacy DSA evidence observed on %s. Verify the configuration and mitigate immediately.", "Evidência de DSA legado em %s. Verifique a configuração e mitigue imediatamente.", "Indicios de DSA heredado en %s. Verifique la configuración y mitigue de inmediato.", "%s üzerinde eski DSA bulgusu var. Yapılandırmayı doğrulayın ve hemen önlem alın.", "Indices de DSA ancien sur %s. Vérifiez la configuration et atténuez immédiatement."},
	{"Immediate mitigation advised for DSA, deprecated DH groups and pairing-based cryptography", "Mitigação imediata recomendada para DSA, grupos DH desaconselhados e criptografia baseada em emparelhamentos", "Mitigación inmediata recomendada para DSA, grupos DH desaconsejados y criptografía basada en emparejamientos", "DSA, önerilmeyen DH grupları ve eşleme tabanlı kriptografi için acil önlem öneriliyor", "Atténuation immédiate recommandée pour DSA, groupes DH déconseillés et cryptographie à base de couplages"},
	{"All %d counted endpoints met the key-exchange readiness criterion; authentication and fallback are separate.", "Todos os %d endpoints avaliados atenderam ao critério de troca de chaves; autenticação e fallback são distintos.", "Los %d endpoints evaluados cumplen el criterio de intercambio de claves; autenticación y fallback son distintos.", "Değerlendirilen %d uç nokta anahtar değişimi kriterini karşıladı; kimlik doğrulama ve geri dönüş ayrıdır.", "Les %d points évalués satisfont le critère d’échange de clés ; authentification et repli sont distincts."},
	{"%d of %d counted endpoints did not meet the key-exchange readiness criterion. Review the observed groups and missing evidence.", "%d de %d endpoints avaliados não atenderam ao critério de troca de chaves. Revise grupos e evidências ausentes.", "%d de %d endpoints evaluados no cumplen el criterio de intercambio de claves. Revise grupos y evidencias ausentes.", "%d / %d uç nokta anahtar değişimi kriterini karşılamadı. Gözlemlenen grupları ve eksik kanıtları inceleyin.", "%d sur %d points évalués ne satisfont pas le critère d’échange de clés. Examiner les groupes observés et les preuves manquantes."},
	{"Smaller elliptic curves deprecated now; new standalone use disallowed from 2028. Other covered classical public-key algorithms deprecated from 2029 and generally planned to be disallowed from 2033. Scope varies.", "Curvas menores desaconselhadas agora; uso isolado novo proibido a partir de 2028. Outros algoritmos abrangidos desaconselhados a partir de 2029 e com proibição geral prevista para 2033. O escopo varia.", "Curvas menores desaconsejadas ya; nuevo uso independiente no permitido desde 2028. Otros algoritmos contemplados desaconsejados desde 2029 y con prohibición general prevista desde 2033. El alcance varía.", "Küçük eğriler şimdi önerilmiyor; yeni bağımsız kullanım 2028'den itibaren yasak. Diğer kapsanan algoritmalar 2029'dan itibaren önerilmiyor; 2033'ten itibaren genel yasak planlanıyor. Kapsam değişebilir.", "Petites courbes déconseillées dès maintenant ; nouvel usage autonome interdit dès 2028. Autres algorithmes concernés déconseillés dès 2029 et interdiction générale prévue dès 2033. Le périmètre varie."},
	{"%d counted endpoints did not meet the readiness criterion. Review the separate certificate and algorithm findings; fallback and untested systems are not ruled out.", "%d endpoints avaliados não cumpriram o critério. Revise os achados de certificados e algoritmos; fallback e sistemas não testados permanecem possíveis.", "%d endpoints evaluados no cumplen el criterio. Revise los hallazgos de certificados y algoritmos; no se descartan fallback ni sistemas sin probar.", "%d uç nokta kriteri karşılamadı. Sertifika ve algoritma bulgularını inceleyin; geri dönüş ve test edilmeyen sistemler dışlanamaz.", "%d points évalués ne satisfont pas le critère. Examiner les constats sur certificats et algorithmes ; repli et systèmes non testés restent possibles."},

	// deadlines
	{"Classical key exchange (ECDH, RSA)", "Troca de chaves clássica (ECDH, RSA)", "Intercambio de claves clásico (ECDH, RSA)", "Klasik anahtar değişimi (ECDH, RSA)", "Échange de clés classique (ECDH, RSA)"},
	{"RSA key exchange (no forward secrecy)", "Troca de chaves RSA (sem forward secrecy)", "Intercambio de claves RSA (sin forward secrecy)", "RSA anahtar değişimi (ileri gizlilik yok)", "Échange de clés RSA (sans confidentialité persistante)"},
	{"Classical certificates (RSA, ECDSA)", "Certificados clássicos (RSA, ECDSA)", "Certificados clásicos (RSA, ECDSA)", "Klasik sertifikalar (RSA, ECDSA)", "Certificats classiques (RSA, ECDSA)"},
	{"Certificate lifetime", "Validade dos certificados", "Vigencia de los certificados", "Sertifika geçerlilik süresi", "Durée de validité des certificats"},
	{"TLS 1.0 and 1.1", "TLS 1.0 e 1.1", "TLS 1.0 y 1.1", "TLS 1.0 ve 1.1", "TLS 1.0 et 1.1"},
	{"CNSA 2.0 (US national security systems)", "CNSA 2.0 (segurança nacional dos EUA)", "CNSA 2.0 (seguridad nacional de EE. UU.)", "CNSA 2.0 (ABD ulusal güvenlik sistemleri)", "CNSA 2.0 (sécurité nationale américaine)"},
	{"No connection could be tested.", "Nenhuma conexão pôde ser testada.", "No se pudo probar ninguna conexión.", "Hiçbir bağlantı test edilemedi.", "Aucune connexion n'a pu être testée."},
	{"All %d tested connections already use ML-KEM.", "Todas as %d conexões testadas já usam ML-KEM.", "Las %d conexiones probadas ya usan ML-KEM.", "Test edilen %d bağlantının tümü zaten ML-KEM kullanıyor.", "Les %d connexions testées utilisent déjà ML-KEM."},
	{"%d of %d tested connections still use classical key exchange. Traffic recorded today can be decrypted once a large quantum computer exists, whatever the date.", "%d de %d conexões testadas ainda usam troca de chaves clássica. O tráfego gravado hoje poderá ser decifrado quando existir um grande computador quântico, seja qual for a data.", "%d de %d conexiones probadas todavía usan intercambio de claves clásico. El tráfico grabado hoy podrá descifrarse cuando exista una gran computadora cuántica, sea cual sea la fecha.", "%d bağlantı (test edilen %d bağlantı içinden) hâlâ klasik anahtar değişimi kullanıyor. Bugün kaydedilen trafik, tarih ne olursa olsun, büyük bir kuantum bilgisayar ortaya çıktığında çözülebilir.", "%d des %d connexions testées utilisent encore un échange de clés classique. Le trafic enregistré aujourd'hui pourra être déchiffré dès qu'un grand ordinateur quantique existera, quelle que soit la date."},
	{"Allowed on %s. Breaking the one certificate key later opens every recorded session that used it.", "Permitida em %s. Quebrar essa única chave de certificado no futuro abre todas as sessões gravadas que a usaram.", "Permitido en %s. Romper esa única clave de certificado en el futuro abre todas las sesiones grabadas que la usaron.", "%s üzerinde izin veriliyor. Bu tek sertifika anahtarı ileride kırılırsa, onu kullanan kaydedilmiş tüm oturumlar açılır.", "Autorisé sur %s. Casser cette seule clé de certificat ouvrirait toutes les sessions enregistrées qui l'ont utilisée."},
	{"Not offered on the tested web servers.", "Não oferecida nos servidores web testados.", "No se ofrece en los servidores web probados.", "Test edilen web sunucularında sunulmuyor.", "Non proposé sur les serveurs web testés."},
	{"Every certificate found is signed with a classical algorithm, like everyone's. Public CAs can't issue ML-DSA certificates for browsers yet, so the move will be a renewal once they can.", "Todos os certificados encontrados são assinados com um algoritmo clássico, como os de todo mundo. As CAs públicas ainda não emitem certificados ML-DSA para navegadores; a mudança será uma renovação quando puderem.", "Todos los certificados encontrados están firmados con un algoritmo clásico, como los de todos. Las CA públicas todavía no emiten certificados ML-DSA para navegadores; el cambio será una renovación cuando puedan.", "Bulunan tüm sertifikalar, herkesinki gibi klasik bir algoritmayla imzalanmış. Genel sertifika otoriteleri tarayıcılar için henüz ML-DSA sertifikası veremiyor; verebildiklerinde geçiş bir yenilemeden ibaret olacak.", "Tous les certificats trouvés sont signés avec un algorithme classique, comme partout ailleurs. Les autorités publiques ne peuvent pas encore émettre de certificats ML-DSA pour les navigateurs ; le passage se fera par un simple renouvellement quand ce sera possible."},
	{"Certificates over 100 days on %s. Automate renewal before March 2027.", "Certificados com mais de 100 dias em %s. Automatize a renovação antes de março de 2027.", "Certificados de más de 100 días en %s. Automatice la renovación antes de marzo de 2027.", "%s üzerinde 100 günden uzun süreli sertifikalar var. Mart 2027'den önce yenilemeyi otomatikleştirin.", "Certificats de plus de 100 jours sur %s. Automatisez le renouvellement avant mars 2027."},
	{"Certificates found are 100 days or shorter, so renewal is likely already automated.", "Os certificados encontrados têm 100 dias ou menos, então a renovação provavelmente já é automática.", "Los certificados encontrados tienen 100 días o menos, así que la renovación probablemente ya está automatizada.", "Bulunan sertifikalar 100 gün veya daha kısa süreli; yenileme büyük olasılıkla zaten otomatik.", "Les certificats trouvés durent 100 jours ou moins : le renouvellement est sans doute déjà automatisé."},
	{"Still accepted on %s. These versions were deprecated in 2021.", "Ainda aceitos em %s. Essas versões foram descontinuadas em 2021.", "Todavía aceptadas en %s. Estas versiones se retiraron en 2021.", "%s üzerinde hâlâ kabul ediliyor. Bu sürümler 2021'de kullanımdan kaldırıldı.", "Encore acceptés sur %s. Ces versions ont été retirées en 2021."},
	{"The website accepts ML-KEM-1024. Only matters if you sell to US national security systems.", "O site aceita ML-KEM-1024. Só importa se você vende para sistemas de segurança nacional dos EUA.", "El sitio acepta ML-KEM-1024. Solo importa si vende a sistemas de seguridad nacional de EE. UU.", "Web sitesi ML-KEM-1024'ü kabul ediyor. Yalnızca ABD ulusal güvenlik sistemlerine satış yapıyorsanız önemlidir.", "Le site accepte ML-KEM-1024. Cela ne compte que si vous vendez à des systèmes de sécurité nationale américains."},
	{"The website doesn't accept ML-KEM-1024. Only matters if you sell to US national security systems.", "O site não aceita ML-KEM-1024. Só importa se você vende para sistemas de segurança nacional dos EUA.", "El sitio no acepta ML-KEM-1024. Solo importa si vende a sistemas de seguridad nacional de EE. UU.", "Web sitesi ML-KEM-1024'ü kabul etmiyor. Yalnızca ABD ulusal güvenlik sistemlerine satış yapıyorsanız önemlidir.", "Le site n'accepte pas ML-KEM-1024. Cela ne compte que si vous vendez à des systèmes de sécurité nationale américains."},
	{"%s and %d more", "%s e mais %d", "%s y %d más", "%s ve %d tane daha", "%s et %d autres"},
	{"Quantum-vulnerable key establishment deprecated", "Troca de chaves clássica passa a ser desaconselhada", "El intercambio de claves clásico pasa a estar desaconsejado", "Klasik anahtar değişimi artık önerilmiyor", "L'échange de clés classique devient déconseillé"},
	{"High-risk systems in the EU moved to post-quantum", "Sistemas de alto risco na UE já devem usar criptografia pós-quântica", "Los sistemas de alto riesgo en la UE ya deben usar cifrado poscuántico", "AB'deki yüksek riskli sistemler kuantuma dayanıklı şifrelemeye geçmiş olmalı", "Les systèmes à haut risque de l'UE doivent être passés au post-quantique"},
	{"Disallowed for US federal use", "Proibido para uso federal nos EUA", "Prohibido para uso federal en EE. UU.", "ABD federal kurumlarında yasak", "Interdit pour l'usage fédéral américain"},
	{"RSA deprecated", "RSA passa a ser desaconselhado", "RSA pasa a estar desaconsejado", "RSA artık önerilmiyor", "RSA devient déconseillé"},
	{"RSA disallowed", "RSA proibido", "RSA prohibido", "RSA yasak", "RSA interdit"},
	{"RSA-2048 and P-256 signatures deprecated", "Assinaturas RSA-2048 e P-256 passam a ser desaconselhadas", "Las firmas RSA-2048 y P-256 pasan a estar desaconsejadas", "RSA-2048 ve P-256 imzaları artık önerilmiyor", "Les signatures RSA-2048 et P-256 deviennent déconseillées"},
	{"Public TLS certificates limited to 200 days", "Certificados TLS públicos limitados a 200 dias", "Certificados TLS públicos limitados a 200 días", "Genel TLS sertifikaları en fazla 200 gün", "Certificats TLS publics limités à 200 jours"},
	{"Limited to 100 days", "Limitados a 100 dias", "Limitados a 100 días", "En fazla 100 gün", "Limités à 100 jours"},
	{"Limited to 47 days", "Limitados a 47 dias", "Limitados a 47 días", "En fazla 47 gün", "Limités à 47 jours"},
	{"TLS 1.0 and 1.1 deprecated", "TLS 1.0 e 1.1 oficialmente aposentados", "TLS 1.0 y 1.1 retirados oficialmente", "TLS 1.0 ve 1.1 resmen kullanımdan kaldırıldı", "TLS 1.0 et 1.1 officiellement retirés"},
	{"Web servers and cloud services support and prefer ML-KEM-1024", "Servidores web e serviços em nuvem suportam e preferem ML-KEM-1024", "Servidores web y servicios en la nube admiten y prefieren ML-KEM-1024", "Web sunucuları ve bulut hizmetleri ML-KEM-1024'ü destekler ve tercih eder", "Les serveurs web et services cloud prennent en charge et privilégient ML-KEM-1024"},
	{"ML-KEM-1024 only", "Somente ML-KEM-1024", "Solo ML-KEM-1024", "Yalnızca ML-KEM-1024", "ML-KEM-1024 uniquement"},

	// section titles
	{"Website (HTTPS)", "Site (HTTPS)", "Sitio web (HTTPS)", "Web sitesi (HTTPS)", "Site web (HTTPS)"},
	{"Subdomains (from certificate logs)", "Subdomínios (dos registros de certificados)", "Subdominios (de los registros de certificados)", "Alt alan adları (sertifika kayıtlarından)", "Sous-domaines (journaux de certificats)"},
	{"Email (inbound SMTP)", "E-mail (SMTP de entrada)", "Correo (SMTP entrante)", "E-posta (gelen SMTP)", "E-mail (SMTP entrant)"},
	{"Third parties your homepage loads", "Terceiros carregados pela página inicial", "Terceros que carga la página de inicio", "Ana sayfanızın yüklediği üçüncü taraflar", "Tiers chargés par votre page d'accueil"},
	{"DNS (DNSSEC)", "DNS (DNSSEC)", "DNS (DNSSEC)", "DNS (DNSSEC)", "DNS (DNSSEC)"},
	{"Crypto agility and privacy (DNS)", "Agilidade criptográfica e privacidade (DNS)", "Agilidad criptográfica y privacidad (DNS)", "Kripto çevikliği ve gizlilik (DNS)", "Agilité cryptographique et confidentialité (DNS)"},
	{"Email clients (IMAP, POP3, submission)", "Clientes de e-mail (IMAP, POP3, envio)", "Clientes de correo (IMAP, POP3, envío)", "E-posta istemcileri (IMAP, POP3, gönderim)", "Clients de messagerie (IMAP, POP3, envoi)"},
	{"SSH", "SSH", "SSH", "SSH", "SSH"},
	{"Name servers: encrypted DNS (DoT)", "Servidores de nomes: DNS criptografado (DoT)", "Servidores de nombres: DNS cifrado (DoT)", "Ad sunucuları: şifreli DNS (DoT)", "Serveurs de noms : DNS chiffré (DoT)"},
	{"Other TLS services", "Outros serviços TLS", "Otros servicios TLS", "Diğer TLS hizmetleri", "Autres services TLS"},
	{"Time server (NTS)", "Servidor de horário (NTS)", "Servidor de hora (NTS)", "Zaman sunucusu (NTS)", "Serveur de temps (NTS)"},
	{"DNS resolver (DoT, DoH)", "Resolvedor DNS (DoT, DoH)", "Resolutor DNS (DoT, DoH)", "DNS çözümleyici (DoT, DoH)", "Résolveur DNS (DoT, DoH)"},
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
	if s == "" {
		return s
	}
	var pick func(t tr) string
	switch lang {
	case "pt":
		pick = func(t tr) string { return t.pt }
	case "es":
		pick = func(t tr) string { return t.es }
	case "tr":
		pick = func(t tr) string { return t.tk }
	case "fr":
		pick = func(t tr) string { return t.fr }
	default:
		return s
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
	if lang == "en" || !slices.Contains(languages, lang) {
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
	"keyreuse":  "Stop reusing encryption keys between connections",
	"certlife":  "Automate certificate renewal",
	"certchain": "Fix the certificate chain",
	"certp256":  "Review public CA paths for P-256 (15 March 2027)",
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
