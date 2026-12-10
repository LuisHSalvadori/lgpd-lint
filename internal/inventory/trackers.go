package inventory

import (
	"path/filepath"
	"regexp"
	"strings"
)

type trackerRule struct {
	provider              string
	category              string
	internationalTransfer bool
	dataCollected         string
	article               string
	risk                  RCISRisk
	action                string
	pattern               *regexp.Regexp
}

var externalTrackerRules = []trackerRule{
	{
		provider:              "Google Analytics (GA4 / gtag)",
		category:              "Analytics & Cookies",
		internationalTransfer: true,
		dataCollected:         "IP, identificadores de cookie/dispositivo, eventos de navegação",
		article:               "LGPD Art. 7º, I, Art. 33 e Res. CD/ANPD nº 19/2024",
		risk:                  RiskMedium,
		action:                "Exigir consentimento prévio (banner de cookies / Consent Mode v2), documentar transferência EUA (Art. 33) e listar na Política de Privacidade.",
		pattern:               regexp.MustCompile(`(?i)(?:googletagmanager\.com/gtag|google-analytics\.com/(?:analytics|g/collect|ga\.js)|\bgtag\s*\(\s*['"](?:config|event|js)['"]|<GoogleAnalytics\b|\b(?:GoogleAnalytics|sendGAEvent)\b[^;\n]*@next/third-parties/google|\bsendGAEvent\s*\()`),
	},
	{
		provider:              "Google Tag Manager (GTM)",
		category:              "Tag Manager / Orquestrador",
		internationalTransfer: true,
		dataCollected:         "Container de scripts de terceiros (analytics/ads/cookies)",
		article:               "LGPD Art. 6º, VI, Art. 33 e Res. CD/ANPD nº 19/2024",
		risk:                  RiskMedium,
		action:                "Auditar tags disparadas no GTM, integrar com Consent Mode e listar operadores ativos na Política de Privacidade.",
		// Keep GTM-XXXXXX case-sensitive so lowercase CSS/HTML tokens like "gtm-container" or "gtm-script" never match.
		pattern: regexp.MustCompile(`(?:(?i:googletagmanager\.com/gtm\.js)|\bGTM-[A-Z0-9]{6,10}\b)`),
	},
	{
		provider:              "Google AdSense / Google Ads",
		category:              "Publicidade & Perfilamento",
		internationalTransfer: true,
		dataCollected:         "Cookies publicitários, perfil comportamental, IP e conversões",
		article:               "LGPD Art. 7º, I, Art. 20 e Art. 33",
		risk:                  RiskHigh,
		action:                "Bloquear carregamento até consentimento explícito para cookies de marketing e informar compartilhamento com rede de anúncios.",
		pattern:               regexp.MustCompile(`(?i)(?:pagead2\.googlesyndication\.com|googleadservices\.com|doubleclick\.net|\badsbygoogle\b)`),
	},
	{
		provider:              "Meta / Facebook Pixel",
		category:              "Publicidade & Perfilamento",
		internationalTransfer: true,
		dataCollected:         "Cookies (_fbp/_fbc), eventos de navegação, IP e perfil comportamental",
		article:               "LGPD Art. 7º, I, Art. 20 e Art. 33",
		risk:                  RiskHigh,
		action:                "Condicionar disparo ao consentimento de marketing, evitar envio de PII bruto em eventos e documentar transferência internacional (EUA).",
		pattern:               regexp.MustCompile(`(?i)(?:connect\.facebook\.net/[^'"\s]*fbevents\.js|\bfbq\s*\(\s*['"](?:init|track|trackCustom)['"])`),
	},
	{
		provider:              "TikTok Pixel",
		category:              "Publicidade & Perfilamento",
		internationalTransfer: true,
		dataCollected:         "Cookies publicitários, eventos comportamentais e identificadores de dispositivo",
		article:               "LGPD Art. 7º, I e Art. 33",
		risk:                  RiskHigh,
		action:                "Condicionar ao consentimento explícito de marketing e documentar transferência internacional (Art. 33).",
		pattern:               regexp.MustCompile(`(?i)(?:analytics\.tiktok\.com|\bttq\.(?:load|track|page)\s*\()`),
	},
	{
		provider:              "LinkedIn Insight Tag",
		category:              "Publicidade & Analytics",
		internationalTransfer: true,
		dataCollected:         "Cookies de conversão, IP e metadados de navegação",
		article:               "LGPD Art. 7º, I e Art. 33",
		risk:                  RiskMedium,
		action:                "Condicionar ao consentimento de marketing e listar operador na Política de Privacidade.",
		pattern:               regexp.MustCompile(`(?i)(?:snap\.licdn\.com/li\.lms-analytics|_linkedin_partner_id)`),
	},
	{
		provider:              "Hotjar",
		category:              "Session Replay & Heatmaps",
		internationalTransfer: true,
		dataCollected:         "Gravação de sessão, cliques, rolagem e potencial captura de formulários",
		article:               "LGPD Art. 6º, III, Art. 7º, I e Art. 33",
		risk:                  RiskHigh,
		action:                "Ativar supressão estrita de inputs/PII (data-hj-suppress), exigir consentimento prévio e avaliar inclusão no RIPD.",
		pattern:               regexp.MustCompile(`(?i)(?:static\.hotjar\.com|\bhj\s*\(\s*['"](?:identify|event|stateChange|tagRecording)['"]|\bhjid\s*[:=])`),
	},
	{
		provider:              "Microsoft Clarity",
		category:              "Session Replay & Heatmaps",
		internationalTransfer: true,
		dataCollected:         "Gravação de sessão, heatmaps, IP e interação com telas",
		article:               "LGPD Art. 6º, III, Art. 7º, I e Art. 33",
		risk:                  RiskHigh,
		action:                "Configurar mascaramento estrito de conteúdo/formulários (data-clarity-mask) e exigir consentimento prévio.",
		pattern:               regexp.MustCompile(`(?i)(?:clarity\.ms/tag/|\bclarity\s*\(\s*['"](?:set|identify|consent|event)['"])`),
	},
	{
		provider:              "Mixpanel",
		category:              "Product Analytics",
		internationalTransfer: true,
		dataCollected:         "Eventos de produto, propriedades de usuário e identificadores de sessão",
		article:               "LGPD Art. 6º, III e Art. 33",
		risk:                  RiskMedium,
		action:                "Usar IDs pseudonimizados (nunca CPF/e-mail como distinct_id) e documentar transferência internacional.",
		pattern:               regexp.MustCompile(`(?i)(?:cdn\.mxpnl\.com|\bmixpanel\.(?:init|track|identify)\s*\()`),
	},
	{
		provider:              "Amplitude",
		category:              "Product Analytics",
		internationalTransfer: true,
		dataCollected:         "Eventos de uso, identificadores de usuário/dispositivo e IP",
		article:               "LGPD Art. 6º, III e Art. 33",
		risk:                  RiskMedium,
		action:                "Pseudonimizar userId, evitar propriedades com PII sensível e listar na Política de Privacidade.",
		pattern:               regexp.MustCompile(`(?i)(?:cdn\.amplitude\.com|\bamplitude\.(?:init|track|setUserId)\s*\()`),
	},
	{
		provider:              "PostHog",
		category:              "Product Analytics / Replay",
		internationalTransfer: true,
		dataCollected:         "Eventos de produto, session replay opcional e propriedades de usuário",
		article:               "LGPD Art. 6º, III e Art. 33",
		risk:                  RiskMedium,
		action:                "Configurar maskAllInputs/maskAllText se usar replay, preferir self-host ou documentar transferência (US/EU).",
		pattern:               regexp.MustCompile(`(?i)(?:(?:app|us\.i|eu\.i)\.posthog\.com|\bposthog\.(?:init|capture|identify)\s*\()`),
	},
	{
		provider:              "Segment",
		category:              "CDP / Roteamento de Eventos",
		internationalTransfer: true,
		dataCollected:         "Eventos e traços de identidade redistribuídos a múltiplos destinos",
		article:               "LGPD Art. 6º, VI e Art. 33",
		risk:                  RiskMedium,
		action:                "Mapear todos os destinos conectados no Segment e restringir envio de PII em analytics.identify().",
		pattern:               regexp.MustCompile(`(?i)(?:cdn\.segment\.com/analytics\.js|@segment/analytics-next|\bAnalyticsBrowser\.load\s*\()`),
	},
	{
		provider:              "Sentry",
		category:              "Telemetria & Monitoramento de Erros",
		internationalTransfer: true,
		dataCollected:         "Stack traces, breadcrumbs, headers HTTP e contexto de usuário",
		article:               "LGPD Art. 46 e Art. 33",
		risk:                  RiskMedium,
		action:                "Manter sendDefaultPii: false, configurar beforeSend para mascarar PII/tokens e listar operador no ROPA.",
		pattern:               regexp.MustCompile(`(?i)(?:@sentry/[a-z0-9\-]+|\bSentry\.init\s*\(|browser\.sentry-cdn\.com)`),
	},
	{
		provider:              "Datadog RUM",
		category:              "Telemetria & Real User Monitoring",
		internationalTransfer: true,
		dataCollected:         "Métricas de performance, erros, IP e opcionalmente gravação de sessão",
		article:               "LGPD Art. 46 e Art. 33",
		risk:                  RiskMedium,
		action:                "Configurar defaultPrivacyLevel: 'mask-user-input' e documentar transferência internacional.",
		pattern:               regexp.MustCompile(`(?i)(?:@datadog/browser-rum|\bdatadogRum\.init\s*\(|browser-intake-datadoghq)`),
	},
	{
		provider:              "Cloudflare Web Analytics",
		category:              "Analytics (Privacy-First)",
		internationalTransfer: true,
		dataCollected:         "Métricas agregadas de tráfego/Core Web Vitals (sem cookies de terceiros)",
		article:               "LGPD Art. 6º, VI (Transparência) e Art. 33",
		risk:                  RiskLow,
		action:                "Citar na Política de Privacidade para transparência exata (Art. 6º, VI), mesmo sem uso de cookies.",
		pattern:               regexp.MustCompile(`(?i)(?:static\.cloudflareinsights\.com/beacon|cloudflareinsights\.com)`),
	},
	{
		provider:              "Plausible Analytics",
		category:              "Analytics (Privacy-First)",
		internationalTransfer: true,
		dataCollected:         "Métricas agregadas de visualização de página (sem cookies persistentes)",
		article:               "LGPD Art. 6º, VI (Transparência) e Art. 33",
		risk:                  RiskLow,
		action:                "Documentar na Política de Privacidade como analytics agregado/privacy-first e informar região de hospedagem (UE/self-host).",
		pattern:               regexp.MustCompile(`(?i)plausible\.io/js/`),
	},
	{
		provider:              "Umami Analytics",
		category:              "Analytics (Privacy-First)",
		internationalTransfer: true,
		dataCollected:         "Métricas agregadas de navegação (sem cookies persistentes)",
		article:               "LGPD Art. 6º, VI (Transparência) e Art. 33",
		risk:                  RiskLow,
		action:                "Documentar na Política de Privacidade como analytics agregado/privacy-first e verificar se usa nuvem ou self-host.",
		pattern:               regexp.MustCompile(`(?i)(?:analytics|cloud)\.umami\.is`),
	},
	{
		provider:              "Vercel Analytics",
		category:              "Analytics (Privacy-First)",
		internationalTransfer: true,
		dataCollected:         "Métricas agregadas de tráfego e Core Web Vitals",
		article:               "LGPD Art. 6º, VI (Transparência) e Art. 33",
		risk:                  RiskLow,
		action:                "Documentar Vercel como operador na Política de Privacidade (Art. 6º, VI e Art. 33).",
		pattern:               regexp.MustCompile(`(?i)@vercel/analytics`),
	},
	{
		provider:              "Intercom",
		category:              "Chat & Suporte",
		internationalTransfer: true,
		dataCollected:         "Cookies de identificação, conversas de suporte, nome e e-mail",
		article:               "LGPD Art. 7º, I/V e Art. 33",
		risk:                  RiskMedium,
		action:                "Formalizar DPA com operador, informar no aviso de privacidade e definir prazo de retenção do histórico de atendimento.",
		pattern:               regexp.MustCompile(`(?i)widget\.intercom\.io`),
	},
	{
		provider:              "HubSpot",
		category:              "CRM & Automação de Marketing",
		internationalTransfer: true,
		dataCollected:         "Cookies de rastreamento, formulários de leads, nome e e-mail",
		article:               "LGPD Art. 7º, I/V e Art. 33",
		risk:                  RiskMedium,
		action:                "Formalizar DPA, exigir consentimento para cookies de marketing e documentar transferência internacional (EUA).",
		pattern:               regexp.MustCompile(`(?i)js(?:-[a-z0-9]+)?\.hs-scripts\.com`),
	},
	{
		provider:              "Crisp Chat",
		category:              "Chat & Suporte",
		internationalTransfer: true,
		dataCollected:         "Cookies de sessão, mensagens de suporte e dados de contato",
		article:               "LGPD Art. 7º, I/V e Art. 33",
		risk:                  RiskMedium,
		action:                "Informar operador na Política de Privacidade e definir política de retenção de conversas.",
		pattern:               regexp.MustCompile(`(?i)client\.crisp\.chat`),
	},
	{
		provider:              "RD Station",
		category:              "CRM & Automação de Marketing",
		internationalTransfer: false,
		dataCollected:         "Cookies de navegação, conversões de leads, nome e e-mail",
		article:               "LGPD Art. 7º, I/V e Art. 39 (Operador)",
		risk:                  RiskMedium,
		action:                "Formalizar contrato de operador (DPA), coletar consentimento/opt-out de marketing e verificar eventual suboperador internacional (Art. 33).",
		pattern:               regexp.MustCompile(`(?i)d335luupugsy2\.cloudfront\.net`),
	},
}

const trackerMaxLineBytes = 16384

func isMarkupTrackerExt(ext string) bool {
	switch ext {
	case ".html", ".htm", ".vue", ".svelte", ".astro", ".php", ".cshtml", ".erb":
		return true
	default:
		return false
	}
}

func isJSXTrackerExt(ext string) bool {
	return ext == ".tsx" || ext == ".jsx"
}

func parseExternalTrackers(displayPath string, src []byte) []ExternalTracker {
	var out []ExternalTracker
	seen := make(map[string]bool)
	sc := newLargeScanner(src)
	lineNum := 0
	inCBlock := false
	inHTMLComment := false
	inTemplateComment := "" // "--}}", "*@", "%>"
	ext := strings.ToLower(filepath.Ext(displayPath))
	isMarkup := isMarkupTrackerExt(ext)
	isJSX := isJSXTrackerExt(ext)

	for sc.Scan() {
		lineNum++
		line := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(line, "lgpd-lint:ignore")
		clean := stripWebComments(line, &inCBlock, &inHTMLComment, &inTemplateComment, isMarkup, isJSX, ext)
		if len(line) > trackerMaxLineBytes || ignored || strings.TrimSpace(clean) == "" {
			continue
		}

		for _, rule := range externalTrackerRules {
			if seen[rule.provider] {
				continue
			}
			if rule.pattern.MatchString(clean) {
				seen[rule.provider] = true
				out = append(out, ExternalTracker{
					File:                  displayPath,
					Line:                  lineNum,
					Provider:              rule.provider,
					Category:              rule.category,
					InternationalTransfer: rule.internationalTransfer,
					DataCollected:         rule.dataCollected,
					Article:               rule.article,
					Risk:                  rule.risk,
					Action:                rule.action,
				})
			}
		}
	}
	return out
}

func isASCIIWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// stripWebComments removes JS/TS (// and /* ... */), JSX ({/* ... */}), HTML (<!-- ... -->),
// and server-side template comments (Blade {{-- ... --}}, PHP #, Razor @* ... *@, ERB <%# ... %>)
// while preserving quoted string literals (including "https://...").
func stripWebComments(line string, inCBlock, inHTMLComment *bool, inTemplateComment *string, isMarkup, isJSX bool, ext string) string {
	var b strings.Builder
	b.Grow(len(line))
	inSingle, inDouble, inBacktick := false, false, false
	isPHP := ext == ".php"
	isRazor := ext == ".cshtml"
	isERB := ext == ".erb"

	for i := 0; i < len(line); i++ {
		c := line[i]

		if *inTemplateComment != "" {
			endTok := *inTemplateComment
			if strings.HasPrefix(line[i:], endTok) {
				*inTemplateComment = ""
				i += len(endTok) - 1
			}
			continue
		}
		if *inHTMLComment {
			if c == '-' && i+2 < len(line) && line[i+1] == '-' && line[i+2] == '>' {
				*inHTMLComment = false
				i += 2
			}
			continue
		}
		if *inCBlock {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				*inCBlock = false
				i++
				if i+1 < len(line) && line[i+1] == '}' {
					i++
				}
			}
			continue
		}

		// Server-side template comment openers (active outside quotes; in Blade/Razor/ERB markup also outside JS strings)
		if !inSingle && !inDouble && !inBacktick {
			if isPHP && strings.HasPrefix(line[i:], "{{--") {
				*inTemplateComment = "--}}"
				i += 3
				continue
			}
			if isRazor && strings.HasPrefix(line[i:], "@*") {
				*inTemplateComment = "*@"
				i++
				continue
			}
			if isERB && strings.HasPrefix(line[i:], "<%#") {
				*inTemplateComment = "%>"
				i += 2
				continue
			}
		}

		if c == '\\' && (inSingle || inDouble || inBacktick) {
			b.WriteByte(c)
			if i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			}
			continue
		}
		if c == '\'' && !inDouble && !inBacktick {
			// In JSX/HTML text nodes (non-PHP), ignore contractions/possessive apostrophes (e.g. "Don't", "Users'")
			// when not already inside a single-quoted string so JSX {/* ... */} stripping is not disabled.
			if !inSingle && (isJSX || (isMarkup && !isPHP)) && i > 0 && isASCIIWordChar(line[i-1]) {
				b.WriteByte(c)
				continue
			}
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if c == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			b.WriteByte(c)
			continue
		}

		// HTML comments (<!--): on pure HTML/Vue/Svelte/Astro allow after prose apostrophes;
		// on JSX and PHP require !inSingle so PHP strings like '<!--' never blind the file.
		if c == '<' && i+3 < len(line) && line[i+1] == '!' && line[i+2] == '-' && line[i+3] == '-' {
			if (isMarkup && !isPHP && !inDouble && !inBacktick) || ((isJSX || isPHP) && !inSingle && !inDouble && !inBacktick) {
				*inHTMLComment = true
				i += 3
				continue
			}
		}

		if !inSingle && !inDouble && !inBacktick {
			if c == '{' && i+2 < len(line) && line[i+1] == '/' && line[i+2] == '*' {
				*inCBlock = true
				i += 2
				continue
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				*inCBlock = true
				i++
				continue
			}
			// PHP single-line '#' comments (excluding PHP 8 attributes '#[')
			if isPHP && c == '#' && (i+1 >= len(line) || line[i+1] != '[') {
				break
			}
			// Avoid breaking unquoted URLs like src=https://...
			if c == '/' && i+1 < len(line) && line[i+1] == '/' && (i == 0 || line[i-1] != ':') {
				break
			}
		}

		b.WriteByte(c)
	}
	return b.String()
}
