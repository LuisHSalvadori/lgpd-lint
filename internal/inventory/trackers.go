package inventory

import (
	"bytes"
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
		pattern:               regexp.MustCompile(`(?i)(?:googletagmanager\.com/gtag|google-analytics\.com/(?:analytics|g/collect|ga\.js)|\bgtag\s*\(\s*['"](?:config|event|js)['"])`),
	},
	{
		provider:              "Google Tag Manager (GTM)",
		category:              "Tag Manager / Orquestrador",
		internationalTransfer: true,
		dataCollected:         "Container de scripts de terceiros (analytics/ads/cookies)",
		article:               "LGPD Art. 6º, VI, Art. 33 e Res. CD/ANPD nº 19/2024",
		risk:                  RiskMedium,
		action:                "Auditar tags disparadas no GTM, integrar com Consent Mode e listar operadores ativos na Política de Privacidade.",
		pattern:               regexp.MustCompile(`(?i)(?:googletagmanager\.com/gtm\.js|\bGTM-[A-Z0-9]{6,10}\b)`),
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
		pattern:               regexp.MustCompile(`(?i)(?:cdn\.segment\.com/analytics\.js|\banalytics\.identify\s*\()`),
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
		provider:              "Plausible / Umami / Vercel Analytics",
		category:              "Analytics (Privacy-First)",
		internationalTransfer: true,
		dataCollected:         "Métricas agregadas de visualização de página (sem cookies persistentes)",
		article:               "LGPD Art. 6º, VI (Transparência)",
		risk:                  RiskLow,
		action:                "Documentar na Política de Privacidade como analytics agregado/privacy-first.",
		pattern:               regexp.MustCompile(`(?i)(?:plausible\.io/js/|@vercel/analytics|analytics\.umami\.is)`),
	},
	{
		provider:              "Intercom / HubSpot / Crisp / RD Station",
		category:              "Chat, CRM & Automação de Marketing",
		internationalTransfer: true,
		dataCollected:         "Cookies de identificação, conversas de suporte, nome/e-mail e leads",
		article:               "LGPD Art. 7º, I/V e Art. 33",
		risk:                  RiskMedium,
		action:                "Formalizar contrato de operador (DPA), informar no aviso de privacidade e definir prazo de retenção de leads.",
		pattern:               regexp.MustCompile(`(?i)(?:widget\.intercom\.io|js\.hs-scripts\.com|client\.crisp\.chat|d335luupugsy2\.cloudfront\.net)`),
	},
}

const (
	trackerMinifiedProbeBytes = 4096
	trackerMaxLineBytes       = 16384
)

func parseExternalTrackers(displayPath string, src []byte) []ExternalTracker {
	// Skip minified single-line web bundles
	if len(src) >= trackerMinifiedProbeBytes && bytes.IndexByte(src[:trackerMinifiedProbeBytes], '\n') == -1 {
		return nil
	}

	var out []ExternalTracker
	seen := make(map[string]bool)
	sc := newLargeScanner(src)
	lineNum := 0

	for sc.Scan() {
		lineNum++
		line := strings.TrimPrefix(sc.Text(), "\uFEFF")
		if len(line) > trackerMaxLineBytes {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.Contains(line, "lgpd-lint:ignore") {
			continue
		}
		// Skip single-line comments (JS/TS, HTML, JSX) to avoid false positives from documentation notes
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "<!--") ||
			strings.HasPrefix(trimmed, "{/*") || strings.HasPrefix(trimmed, "/*") ||
			strings.HasPrefix(trimmed, "* ") {
			continue
		}

		for _, rule := range externalTrackerRules {
			if seen[rule.provider] {
				continue
			}
			if rule.pattern.MatchString(line) {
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
