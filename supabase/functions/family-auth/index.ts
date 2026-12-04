import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function reply(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

const url = Deno.env.get("SUPABASE_URL")!;
const secretKeysRaw = Deno.env.get("SUPABASE_SECRET_KEYS");
const secretKey = secretKeysRaw
  ? JSON.parse(secretKeysRaw).default
  : Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

const admin = createClient(url, secretKey, {
  auth: { autoRefreshToken: false, persistSession: false },
});

const FAMILY_PROFILES: Record<string, { role: "parent" | "daughter"; daughter_id: string | null; display_name: string }> = {
  kalyka: { role: "parent", daughter_id: null, display_name: "Kalyka" },
  carlos: { role: "parent", daughter_id: null, display_name: "Carlos" },
  kaylane: { role: "daughter", daughter_id: "kaylane", display_name: "Kaylane Vitoria" },
  sophia: { role: "daughter", daughter_id: "sophia", display_name: "Sophia Eduarda" },
  sarah: { role: "daughter", daughter_id: "sarah", display_name: "Sarah Ysis" },
  sabliny: { role: "daughter", daughter_id: "sabliny", display_name: "Sabliny Aysla" },
};

async function getParentContext(req: Request) {
  const authHeader = req.headers.get("Authorization") ?? "";
  const jwt = authHeader.replace(/^Bearer\\s+/i, "");
  if (!jwt || jwt === authHeader) return { error: "Sessão não encontrada.", status: 401 as const };

  const { data: userData, error: userError } = await admin.auth.getUser(jwt);
  if (userError || !userData?.user?.id) return { error: "Sessão inválida ou expirada.", status: 401 as const };

  const { data: profile, error: profileError } = await admin
    .from("app_profiles")
    .select("user_id, household_id, role")
    .eq("user_id", userData.user.id)
    .maybeSingle();
  if (profileError) throw profileError;
  if (!profile || profile.role !== "parent") return { error: "Apenas um responsável pode aprovar cadastros.", status: 403 as const };

  return { user: userData.user, profile };
}

async function listPendingRegistrations() {
  const { data: linkedProfiles, error: linkedError } = await admin.from("app_profiles").select("user_id");
  if (linkedError) throw linkedError;
  const linked = new Set((linkedProfiles ?? []).map((row: { user_id: string }) => row.user_id));
  const requests = [];
  for (let page = 1; page <= 10; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
    if (error) throw error;
    const users = data?.users ?? [];
    for (const user of users) {
      const requestedProfile = String(user.user_metadata?.requested_profile ?? "");
      const requested = FAMILY_PROFILES[requestedProfile];
      if (!user.email_confirmed_at || linked.has(user.id) || !requested || !user.email) continue;
      requests.push({
        user_id: user.id,
        email: user.email,
        username: String(user.user_metadata?.username ?? ""),
        display_name: String(user.user_metadata?.display_name ?? ""),
        requested_profile: requestedProfile,
        created_at: user.created_at,
      });
    }
    if (users.length < 1000) break;
  }
  return requests;
}

async function approveRegistration(userId: string, profileId: string, householdId: string) {
  const requested = FAMILY_PROFILES[profileId];
  if (!requested || !userId) return { error: "Cadastro inválido.", status: 400 };
  const { data: targetData, error: targetError } = await admin.auth.admin.getUserById(userId);
  if (targetError || !targetData?.user?.email_confirmed_at) return { error: "E-mail ainda não confirmado ou cadastro inexistente.", status: 403 };
  if (String(targetData.user.user_metadata?.requested_profile ?? "") !== profileId) {
    return { error: "O perfil aprovado não corresponde ao perfil solicitado.", status: 400 };
  }

  const { data: alreadyLinked, error: linkedError } = await admin
    .from("app_profiles").select("user_id").eq("user_id", userId).maybeSingle();
  if (linkedError) throw linkedError;
  if (alreadyLinked) return { error: "Este cadastro já possui um perfil.", status: 409 };

  const memberQuery = admin.from("app_profiles").select("user_id");
  const { data: existingMember, error: memberError } = requested.daughter_id
    ? await memberQuery.eq("daughter_id", requested.daughter_id).maybeSingle()
    : await memberQuery.eq("display_name", requested.display_name).eq("role", "parent").maybeSingle();
  if (memberError) throw memberError;
  if (existingMember) return { error: "Este perfil familiar já está vinculado a outra conta.", status: 409 };

  const { error: insertError } = await admin.from("app_profiles").insert({
    user_id: userId,
    household_id: householdId,
    role: requested.role,
    daughter_id: requested.daughter_id,
    display_name: requested.display_name,
  });
  if (insertError) throw insertError;
  return { success: true };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return reply({ error: "Método não permitido." }, 405);

  try {
    const body = await req.json();
    const action = String(body?.action ?? "");

    if (action === "list_pending_registrations") {
      const requester = await getParentContext(req);
      if ("error" in requester) return reply({ error: requester.error }, requester.status);
      const requests = await listPendingRegistrations();
      return reply({ requests });
    }

    if (action === "approve_registration") {
      const requester = await getParentContext(req);
      if ("error" in requester) return reply({ error: requester.error }, requester.status);
      const userId = String(body?.user_id ?? "");
      const profileId = String(body?.profile_id ?? "");
      const result = await approveRegistration(userId, profileId, requester.profile.household_id);
      return reply(result, result.status ?? 200);
    }

    if (action === "login") {
      const username = String(body?.username ?? "").trim().toLowerCase();
      const pin = String(body?.pin ?? "");

      if (!/^[a-z0-9._-]{3,40}$/.test(username) || !/^\d{4,8}$/.test(pin)) {
        return reply({ error: "Usuário ou PIN inválido." }, 400);
      }

      const { data: valid, error: verifyError } = await admin.rpc("verify_login_pin", {
        p_username: username,
        p_pin: pin,
      });
      if (verifyError) throw verifyError;
      if (valid !== true) return reply({ error: "Usuário ou PIN incorreto, ou acesso temporariamente bloqueado." }, 401);

      const { data: contexts, error: contextError } = await admin.rpc("get_login_context", {
        p_username: username,
      });
      if (contextError) throw contextError;
      const context = Array.isArray(contexts) ? contexts[0] : null;
      if (!context?.auth_user_id) return reply({ error: "Cadastro de acesso ainda não foi concluído." }, 403);

      const { data: userData, error: userError } = await admin.auth.admin.getUserById(context.auth_user_id);
      if (userError || !userData?.user?.email) throw userError ?? new Error("Conta de autenticação não encontrada.");

      const { data: linkData, error: linkError } = await admin.auth.admin.generateLink({
        type: "magiclink",
        email: userData.user.email,
      });
      if (linkError) throw linkError;
      const tokenHash = linkData?.properties?.hashed_token;
      if (!tokenHash) throw new Error("Não foi possível criar a sessão segura.");

      return reply({
        token_hash: tokenHash,
        verification_type: "magiclink",
        must_change_pin: context.must_change_pin === true,
      });
    }

    if (action === "change_pin") {
      const authHeader = req.headers.get("Authorization") ?? "";
      const jwt = authHeader.replace(/^Bearer\s+/i, "");
      if (!jwt || jwt === authHeader) return reply({ error: "Sessão não encontrada." }, 401);

      const { data: userData, error: userError } = await admin.auth.getUser(jwt);
      if (userError || !userData?.user?.id) return reply({ error: "Sessão inválida ou expirada." }, 401);

      const newPin = String(body?.new_pin ?? "");
      if (!/^\d{4,8}$/.test(newPin)) return reply({ error: "Escolha um PIN de 4 a 8 números." }, 400);

      const { error: changeError } = await admin.rpc("complete_pin_change", {
        p_auth_user_id: userData.user.id,
        p_new_pin: newPin,
      });
      if (changeError) throw changeError;

      return reply({ success: true });
    }

    return reply({ error: "Ação não reconhecida." }, 400);
  } catch (error) {
    console.error("family-auth error:", error);
    return reply({ error: "Não foi possível concluir a operação. Tente novamente." }, 500);
  }
});
