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
  if ("topic" in obj) {
    return jsonResponse(
      { ok: false, error: "Campo 'topic' não é aceito pelo cliente." },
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
    p_chave_janela: `ntfy:${ip}:${minutoAtual}`,
    p_limite: RATE_LIMIT_POR_MINUTO,
    p_ttl_segundos: 90,
  });

  if (rlErr) {
    console.error("Erro rate limit ntfy:", rlErr.message);
    return jsonResponse({ ok: false, error: "Erro ao validar limite de notificações." }, 500, corsHeaders);
  }

  if (!rl?.permitido) {
    return jsonResponse(
      { ok: false, error: "Limite de notificações por minuto atingido." },
      429,
      corsHeaders,
    );
  }

  // Resolve o tópico somente no servidor (nunca no frontend)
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
      { ok: false, error: "Segredo NTFY_TOPIC não configurado no Supabase." },
      500,
      corsHeaders,
    );
  }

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

    const resp = await fetch("https://ntfy.sh", {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
      },
      signal: AbortSignal.timeout(8_000),
      body: JSON.stringify(ntfyPayload),
    });

    if (!resp.ok) {
      const detalhe = await resp.text().catch(() => "");
      console.error("Erro ntfy.sh:", resp.status, detalhe.slice(0, 300));
      return jsonResponse(
        { ok: false, error: `Falha ao enviar para ntfy.sh (HTTP ${resp.status}).` },
        502,
        corsHeaders,
      );
    }

    return jsonResponse({ ok: true }, 200, corsHeaders);
  } catch (err) {
    console.error("Erro de rede ntfy.sh:", err);
    return jsonResponse(
      { ok: false, error: "Não foi possível conectar ao serviço ntfy.sh." },
      502,
      corsHeaders,
    );
  }
});
