import { createClient } from "npm:@supabase/supabase-js@2";

const MAX_BODY_BYTES = 4096;
const MAX_TITLE_LEN = 140;
const MAX_MESSAGE_LEN = 1500;
const MAX_TAGS = 8;
const RATE_LIMIT_POR_MINUTO = 15;

function montarCorsHeaders(req: Request): Record<string, string> {
  const permitidas = (Deno.env.get("ALLOWED_ORIGIN") || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const origin = req.headers.get("origin") || "";
  const originAutorizada = origin && permitidas.includes(origin) ? origin : "";

  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
    "Vary": "Origin",
  };

  if (originAutorizada) {
    headers["Access-Control-Allow-Origin"] = originAutorizada;
  }

  return headers;
}

function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  corsHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function extrairIp(req: Request): string {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  return req.headers.get("cf-connecting-ip") || "desconhecido";
}

function normalizarTags(raw: unknown): string[] {
  let lista: unknown[] = [];
  if (Array.isArray(raw)) {
    lista = raw;
  } else if (typeof raw === "string") {
    lista = raw.split(",");
  }

  const saida: string[] = [];
  const vistos = new Set<string>();
  for (const item of lista) {
    if (typeof item !== "string") continue;
    const limpa = item.replace(/[^a-zA-Z0-9_+\-]/g, "").trim().slice(0, 32);
    if (!limpa || vistos.has(limpa)) continue;
    vistos.add(limpa);
    saida.push(limpa);
    if (saida.length >= MAX_TAGS) break;
  }
  return saida;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function normalizarPrioridade(raw: unknown): number {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.min(5, Math.max(1, Math.round(raw)));
  }
  if (typeof raw === "string") {
    const p = raw.trim().toLowerCase();
    if (p === "min" || p === "1") return 1;
    if (p === "low" || p === "2") return 2;
    if (p === "default" || p === "3") return 3;
    if (p === "high" || p === "4") return 4;
    if (p === "urgent" || p === "max" || p === "5") return 5;
  }
  return 3;
}

Deno.serve(async (req: Request) => {
  const corsHeaders = montarCorsHeaders(req);

  if (req.headers.get("origin") && !corsHeaders["Access-Control-Allow-Origin"]) {
    return jsonResponse({ ok: false, error: "Origem não autorizada." }, 403, corsHeaders);
  }

  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return jsonResponse({ ok: false, error: "Método não permitido. Use POST." }, 405, corsHeaders);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !serviceRoleKey) {
    return jsonResponse({ ok: false, error: "Configuração do Supabase ausente." }, 500, corsHeaders);
  }

  let rawText = "";
  try {
    rawText = await req.text();
  } catch {
    return jsonResponse({ ok: false, error: "Corpo da requisição ilegível." }, 400, corsHeaders);
  }

  if (new TextEncoder().encode(rawText).length > MAX_BODY_BYTES) {
    return jsonResponse(
      { ok: false, error: "Notificação excede o tamanho máximo permitido." },
      413,
      corsHeaders,
    );
  }

  let body: unknown;
  try {
    body = JSON.parse(rawText);
  } catch {
    return jsonResponse({ ok: false, error: "JSON inválido." }, 400, corsHeaders);
  }

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return jsonResponse({ ok: false, error: "Formato inválido." }, 400, corsHeaders);
  }

  const obj = body as Record<string, unknown>;
  if ("topic" in obj || "chat_id" in obj || "bot_token" in obj || "token" in obj) {
    return jsonResponse(
      { ok: false, error: "Parâmetro de destino não é aceito pelo cliente." },
      400,
      corsHeaders,
    );
  }

  const title = typeof obj.title === "string"
    ? obj.title.replace(/[\r\n\t]+/g, " ").trim().slice(0, MAX_TITLE_LEN)
    : "SUBINOVA";
  const message = typeof obj.message === "string"
    ? obj.message.trim().slice(0, MAX_MESSAGE_LEN)
    : "";

  if (!message && !title) {
    return jsonResponse({ ok: false, error: "Mensagem vazia." }, 400, corsHeaders);
  }

  const tags = normalizarTags(obj.tags);
  const priority = normalizarPrioridade(obj.priority);

  const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false },
  });

  // Rate limit por IP para evitar spam de notificações
  const ip = extrairIp(req);
  const minutoAtual = new Date().toISOString().slice(0, 16);
  const { data: rl, error: rlErr } = await supabaseAdmin.rpc("consumir_cota_ia", {
    p_chave_janela: `notif:${ip}:${minutoAtual}`,
    p_limite: RATE_LIMIT_POR_MINUTO,
    p_ttl_segundos: 90,
  });

  if (rlErr) {
    console.error("Erro rate limit notificacao:", rlErr.message);
    return jsonResponse({ ok: false, error: "Erro ao validar limite de notificações." }, 500, corsHeaders);
  }

  if (!rl?.permitido) {
    return jsonResponse(
      { ok: false, error: "Limite de notificações por minuto atingido." },
      429,
      corsHeaders,
    );
  }

  // Canal principal: Telegram Bot API (segredos somente no servidor, sem limite por IP compartilhado)
  const telegramToken = (Deno.env.get("TELEGRAM_BOT_TOKEN") || "").trim();
  const telegramChatId = (Deno.env.get("TELEGRAM_CHAT_ID") || "").trim();

  if ((telegramToken && !telegramChatId) || (!telegramToken && telegramChatId)) {
    return jsonResponse(
      {
        ok: false,
        error: "Configuração do Telegram incompleta: defina TELEGRAM_BOT_TOKEN e TELEGRAM_CHAT_ID nos segredos do Supabase.",
      },
      500,
      corsHeaders,
    );
  }

  if (telegramToken && telegramChatId) {
    const tituloEsc = title ? `<b>${escapeHtml(title)}</b>` : "";
    const msgEsc = message ? escapeHtml(message) : "";
    const textoFinal = (tituloEsc && msgEsc && title !== message
      ? `${tituloEsc}\n\n${msgEsc}`
      : (tituloEsc || msgEsc)).slice(0, 4000);

    try {
      const resp = await fetch(`https://api.telegram.org/bot${telegramToken}/sendMessage`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json; charset=utf-8",
        },
        signal: AbortSignal.timeout(8_000),
        body: JSON.stringify({
          chat_id: telegramChatId,
          text: textoFinal,
          parse_mode: "HTML",
          disable_web_page_preview: true,
        }),
      });

      const tgData = await resp.json().catch(() => null);
      if (!resp.ok || !tgData?.ok) {
        const desc = String(tgData?.description || "");
        console.error("Erro Telegram Bot API:", resp.status, desc.slice(0, 200));

        let errMsg = `Falha ao enviar para o Telegram (HTTP ${resp.status}).`;
        if (resp.status === 401) {
          errMsg = "Token do bot Telegram (TELEGRAM_BOT_TOKEN) inválido.";
        } else if (resp.status === 400 && /chat not found|bot was blocked/i.test(desc)) {
          errMsg = "Chat do Telegram não encontrado. Abra seu bot no Telegram, clique em Começar (/start) e confira o TELEGRAM_CHAT_ID.";
        }

        return jsonResponse({ ok: false, error: errMsg }, 502, corsHeaders);
      }

      return jsonResponse({ ok: true, canal: "telegram" }, 200, corsHeaders);
    } catch {
      console.error("Erro de rede ao conectar à API do Telegram.");
      return jsonResponse(
        { ok: false, error: "Não foi possível conectar à API do Telegram." },
        502,
        corsHeaders,
      );
    }
  }

  // Fallback legado opcional: ntfy (somente se Telegram não estiver configurado)
  let topic = (Deno.env.get("NTFY_TOPIC") || "").trim();
  if (!topic) {
    const { data: cfgRow } = await supabaseAdmin
      .from("configuracoes")
      .select("valor")
      .eq("chave", "ntfy_topic")
      .maybeSingle();

    if (cfgRow && typeof cfgRow.valor === "string") {
      topic = cfgRow.valor.trim();
    }
  }

  if (!topic) {
    return jsonResponse(
      {
        ok: false,
        error: "Nenhum canal configurado. Defina TELEGRAM_BOT_TOKEN e TELEGRAM_CHAT_ID nos segredos do Supabase.",
      },
      500,
      corsHeaders,
    );
  }

  const ntfyServerUrl = (Deno.env.get("NTFY_SERVER_URL") || "https://ntfy.sh")
    .trim()
    .replace(/\/+$/, "");
  const ntfyToken = (Deno.env.get("NTFY_TOKEN") || "").trim();

  try {
    const ntfyPayload: Record<string, unknown> = {
      topic,
      title: title || "SUBINOVA",
      message: message || title,
      priority,
    };
    if (tags.length > 0) {
      ntfyPayload.tags = tags;
    }

    const ntfyHeaders: Record<string, string> = {
      "Content-Type": "application/json; charset=utf-8",
    };
    if (ntfyToken) {
      ntfyHeaders["Authorization"] = `Bearer ${ntfyToken}`;
    }

    const resp = await fetch(ntfyServerUrl, {
      method: "POST",
      headers: ntfyHeaders,
      signal: AbortSignal.timeout(8_000),
      body: JSON.stringify(ntfyPayload),
    });

    if (!resp.ok) {
      const detalhe = await resp.text().catch(() => "");
      console.error("Erro ntfy:", resp.status, detalhe.slice(0, 300));
      return jsonResponse(
        { ok: false, error: `Falha ao enviar para ntfy (HTTP ${resp.status}).` },
        502,
        corsHeaders,
      );
    }

    return jsonResponse({ ok: true, canal: "ntfy" }, 200, corsHeaders);
  } catch {
    console.error("Erro de rede ao conectar ao serviço ntfy.");
    return jsonResponse(
      { ok: false, error: "Não foi possível conectar ao serviço ntfy." },
      502,
      corsHeaders,
    );
  }
});
