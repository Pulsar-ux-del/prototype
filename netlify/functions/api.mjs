// DigiKE API. One Netlify Function that answers every request under /api/*.
// Listings, photos, sellers' free-listing counts, M-Pesa codes, reports and
// settings are kept in Netlify Blobs. Set ADMIN_PASSWORD in Netlify to turn on the admin login.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const FEE = 50;
export const FREE = 3;
const DAY = 86400000;

const COUNTIES = ["Baringo","Bomet","Bungoma","Busia","Elgeyo-Marakwet","Embu","Garissa","Homa Bay","Isiolo","Kajiado","Kakamega","Kericho","Kiambu","Kilifi","Kirinyaga","Kisii","Kisumu","Kitui","Kwale","Laikipia","Lamu","Machakos","Makueni","Mandera","Marsabit","Meru","Migori","Mombasa","Murang'a","Nairobi","Nakuru","Nandi","Narok","Nyamira","Nyandarua","Nyeri","Samburu","Siaya","Taita-Taveta","Tana River","Tharaka-Nithi","Trans Nzoia","Turkana","Uasin Gishu","Vihiga","Wajir","West Pokot"];
const CATS = ["Phones", "Laptops", "Accessories"];
const CONDS = ["New", "Like new", "Used - good", "Used - fair"];
const STOCKS = ["", "in", "few"];
const REASONS = ["Looks like a scam", "Asked for money before delivery", "Fake or counterfeit item", "Item already sold", "Other"];

const sha = (s) => createHash("sha256").update(String(s)).digest("hex");
const safeEq = (a, b) => {
  const A = Buffer.from(String(a));
  const B = Buffer.from(String(b));
  return A.length === B.length && timingSafeEqual(A, B);
};
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
const fail = (status, error, message) => json({ error, message: message || error }, status);
const bad = (message) => fail(400, "invalid", message);
const httpError = (http, message) => Object.assign(new Error(message), { http });

const clean = (v, max) =>
  String(v ?? "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").trim().slice(0, max);

function normPhone(p) {
  p = String(p || "").replace(/[\s-]/g, "");
  if (!/^(\+?254|0)(7|1)\d{8}$/.test(p)) return null;
  p = p.replace(/^\+/, "");
  if (p[0] === "0") p = "254" + p.slice(1);
  return p;
}

export function createApp({ stores, env = {}, now = () => Date.now() }) {
  const { listings, photos, meta, sellers, codes, reports, limits } = stores;
  const getJ = (s, k) => s.get(k, { type: "json" });
  const putJ = (s, k, v) => s.setJSON(k, v);

  // ---- admin session tokens (signed with a key made from the admin password) ----
  const adminKey = () => createHash("sha256").update("digike-admin:" + env.ADMIN_PASSWORD).digest();
  const signToken = (exp) =>
    exp + "." + createHmac("sha256", adminKey()).update(String(exp)).digest("hex");
  function isAdmin(req) {
    if (!env.ADMIN_PASSWORD) return false;
    const h = req.headers.get("authorization") || "";
    const tok = h.startsWith("Bearer ") ? h.slice(7) : "";
    const [p, sig] = tok.split(".");
    if (!p || !sig || !(Number(p) > now())) return false;
    return safeEq(sig, createHmac("sha256", adminKey()).update(p).digest("hex"));
  }
  const canManage = (req, l) => {
    if (isAdmin(req)) return true;
    const tok = req.headers.get("x-manage-token") || "";
    return !!(tok && l.manageHash && safeEq(sha(tok), l.manageHash));
  };

  // ---- simple per-visitor rate limit ----
  async function rate(key, max, windowMs) {
    const t = now();
    const rec = await getJ(limits, key);
    const r = rec && rec.reset > t ? rec : { count: 0, reset: t + windowMs };
    if (r.count >= max) return false;
    r.count += 1;
    await putJ(limits, key, r);
    return true;
  }

  // ---- views ----
  const pub = (l) => {
    const { sellerPhone, mpesaCode, manageHash, fee, paid, ...rest } = l;
    return rest;
  };
  const adminView = (l) => {
    const { manageHash, ...rest } = l;
    return rest;
  };
  async function loadAll() {
    const { blobs } = await listings.list();
    const rows = await Promise.all(blobs.slice(0, 2000).map((b) => getJ(listings, b.key)));
    return rows.filter(Boolean);
  }
  async function loadReports() {
    const { blobs } = await reports.list();
    const rows = await Promise.all(blobs.slice(0, 500).map((b) => getJ(reports, b.key)));
    return rows.filter(Boolean).sort((a, b) => b.createdAt - a.createdAt);
  }
  const getSettings = async () => (await getJ(meta, "settings")) || { payTo: "" };

  async function readBody(req) {
    const text = await req.text();
    if (text.length > 420000) throw httpError(413, "That upload is too large.");
    try {
      const v = JSON.parse(text || "{}");
      return v && typeof v === "object" && !Array.isArray(v) ? v : {};
    } catch {
      throw httpError(400, "Bad request.");
    }
  }

  async function removeListing(l) {
    if (l.status === "pending" && l.mpesaCode) await codes.delete(l.mpesaCode);
    await listings.delete(l.id);
    await photos.delete(l.id);
  }

  async function route(req, ctx) {
    const url = new URL(req.url);
    let segs;
    try {
      segs = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
    } catch {
      return bad("Bad address.");
    }
    const m = req.method;
    const ip =
      (ctx && ctx.ip) ||
      req.headers.get("x-nf-client-connection-ip") ||
      (req.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
      "unknown";
    const ipk = sha(ip).slice(0, 16);
    const t = now();
    const [a, b, c] = segs;

    if (a === "health" && m === "GET") return json({ ok: true, adminConfigured: !!env.ADMIN_PASSWORD });

    if (a === "settings" && m === "GET") {
      const s = await getSettings();
      return json({ payTo: s.payTo || "", fee: FEE, free: FREE });
    }

    if (a === "quota" && m === "GET") {
      if (!(await rate("quota:" + ipk, 60, 3600000))) return fail(429, "too_many", "Too many requests. Try again later.");
      const phone = normPhone(url.searchParams.get("phone"));
      if (!phone) return bad("Enter a Kenyan phone number, like 0712 345 678.");
      const rec = (await getJ(sellers, phone)) || { posted: 0 };
      return json({ left: Math.max(0, FREE - (rec.posted || 0)), free: FREE, fee: FEE });
    }

    if (a === "listings" && !b && m === "GET") {
      const rows = (await loadAll()).filter((l) => l.status === "active").sort((x, y) => y.createdAt - x.createdAt);
      return json({ listings: rows.map(pub) });
    }

    if (a === "listings" && b && c === "phone" && m === "GET") {
      if (!(await rate("phone:" + ipk, 40, 3600000))) return fail(429, "too_many", "Too many requests. Try again later.");
      const l = await getJ(listings, b);
      if (!l || l.status !== "active") return fail(404, "not_found", "This listing is not available.");
      return json({ phone: l.sellerPhone });
    }

    if (a === "photo" && b && m === "GET") {
      const l = await getJ(listings, b);
      if (!l || l.status !== "active") return fail(404, "not_found");
      const data = await photos.get(b, { type: "text" });
      const mt = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(data || "");
      if (!mt) return fail(404, "not_found");
      return new Response(Buffer.from(mt[1], "base64"), {
        headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=3600", "x-content-type-options": "nosniff" },
      });
    }

    if (a === "mine" && m === "GET") {
      const ids = (url.searchParams.get("ids") || "").split(",").map((s) => s.trim()).filter(Boolean).slice(0, 30);
      const rows = await Promise.all(ids.map((id) => getJ(listings, id)));
      return json({
        listings: rows.filter(Boolean).map((l) => ({ id: l.id, title: l.title, status: l.status, stock: l.stock || "" })),
      });
    }

    if (a === "listings" && !b && m === "POST") {
      if (!(await rate("post:" + ipk, 10, DAY))) return fail(429, "too_many", "Too many listings from this device today. Try again tomorrow.");
      const q = await readBody(req);
      const title = clean(q.title, 80);
      if (title.length < 4) return bad("Add a clear title.");
      if (!CATS.includes(q.category)) return bad("Choose a category.");
      const price = Math.round(Number(q.price));
      if (!(price >= 100 && price <= 10000000)) return bad("Enter the price in KSh.");
      if (!CONDS.includes(q.condition)) return bad("Choose the condition.");
      if (!COUNTIES.includes(q.county)) return bad("Choose the county where the item is.");
      const sellerName = clean(q.sellerName, 40);
      if (!sellerName) return bad("Enter the name buyers will see.");
      const phone = normPhone(q.sellerPhone);
      if (!phone) return bad("Enter a Kenyan phone number, like 0712 345 678.");
      const stock = STOCKS.includes(q.stock || "") ? q.stock || "" : "";
      const description = clean(q.description, 800);
      let photo = null;
      if (q.photo) {
        if (typeof q.photo !== "string" || q.photo.length > 260000 || !/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(q.photo))
          return bad("That photo could not be used. Try another one.");
        photo = q.photo;
      }

      const rec = (await getJ(sellers, phone)) || { posted: 0 };
      const needPay = (rec.posted || 0) >= FREE;
      let code = "";
      if (needPay) {
        code = clean(q.mpesaCode, 10).toUpperCase();
        if (!/^[A-Z0-9]{10}$/.test(code))
          return fail(402, "payment_required", "Your free listings are used up. Pay KSh " + FEE + " by M-Pesa and enter the 10-character code.");
        const s = await getSettings();
        if (!s.payTo) return fail(503, "payments_closed", "Paid listings are not open yet. Please check back soon.");
        if (await getJ(codes, code)) return fail(409, "code_used", "That M-Pesa code was already used.");
      }

      const id = "l" + randomBytes(8).toString("hex");
      const token = randomBytes(18).toString("hex");
      const l = {
        id, title, category: q.category, price, condition: q.condition, county: q.county, description, stock,
        sellerName, sellerPhone: phone, verified: false, hasPhoto: !!photo,
        status: needPay ? "pending" : "active", createdAt: t, manageHash: sha(token),
      };
      if (needPay) Object.assign(l, { fee: FEE, mpesaCode: code, paid: false });
      await putJ(listings, id, l);
      if (photo) await photos.set(id, photo);
      if (needPay) await putJ(codes, code, { listingId: id });
      await putJ(sellers, phone, { posted: (rec.posted || 0) + 1 });
      return json({ listing: pub(l), manageToken: token, status: l.status }, 201);
    }

    if (a === "listings" && b && !c && (m === "PATCH" || m === "DELETE")) {
      const l = await getJ(listings, b);
      if (!l) return fail(404, "not_found", "Listing not found.");
      if (!canManage(req, l)) return fail(403, "forbidden", "You can only change your own listings.");
      if (m === "DELETE") {
        await removeListing(l);
        return json({ ok: true });
      }
      const q = await readBody(req);
      const admin = isAdmin(req);
      if ("stock" in q) {
        if (!STOCKS.includes(q.stock || "")) return bad("Pick one of the stock labels.");
        l.stock = q.stock || "";
      }
      if (q.status === "sold" && l.status === "active") l.status = "sold";
      if (admin && "verified" in q) l.verified = !!q.verified;
      await putJ(listings, l.id, l);
      return json({ ok: true, listing: pub(l) });
    }

    if (a === "reports" && !b && m === "POST") {
      if (!(await rate("report:" + ipk, 20, 3600000))) return fail(429, "too_many", "Too many reports. Try again later.");
      const q = await readBody(req);
      const l = await getJ(listings, clean(q.listingId, 40));
      if (!l) return fail(404, "not_found", "Listing not found.");
      if (!REASONS.includes(q.reason)) return bad("Choose a reason.");
      const id = "r" + randomBytes(6).toString("hex");
      await putJ(reports, id, { id, listingId: l.id, listingTitle: l.title, reason: q.reason, createdAt: t });
      return json({ ok: true }, 201);
    }

    // ---- admin ----
    if (a === "admin" && b === "login" && m === "POST") {
      if (!env.ADMIN_PASSWORD) return fail(503, "admin_not_configured", "Admin login is not set up yet. Add ADMIN_PASSWORD in Netlify.");
      if (!(await rate("login:" + ipk, 10, 900000))) return fail(429, "too_many", "Too many attempts. Wait 15 minutes and try again.");
      const q = await readBody(req);
      if (!safeEq(sha("pw:" + String(q.password || "")), sha("pw:" + env.ADMIN_PASSWORD)))
        return fail(401, "wrong_password", "Wrong password.");
      const exp = t + 14 * DAY;
      return json({ token: signToken(exp), exp });
    }

    if (a === "admin") {
      if (!isAdmin(req)) return fail(401, "unauthorized", "Please log in again.");
      if (b === "overview" && m === "GET") {
        const all = await loadAll();
        return json({
          pending: all.filter((l) => l.status === "pending").sort((x, y) => x.createdAt - y.createdAt).map(adminView),
          reports: await loadReports(),
          earned: all.filter((l) => l.paid === true).length * FEE,
          active: all.filter((l) => l.status === "active").length,
        });
      }
      if (b === "listings" && c && segs[3] === "approve" && m === "POST") {
        const l = await getJ(listings, c);
        if (!l) return fail(404, "not_found", "Listing not found.");
        l.status = "active";
        l.paid = true;
        await putJ(listings, l.id, l);
        return json({ ok: true });
      }
      if (b === "settings" && m === "PUT") {
        const q = await readBody(req);
        await putJ(meta, "settings", { payTo: clean(q.payTo, 80) });
        return json({ ok: true });
      }
      if (b === "reports" && c && m === "DELETE") {
        await reports.delete(c);
        return json({ ok: true });
      }
    }

    return fail(404, "not_found", "Not found.");
  }

  return async function handle(req, ctx) {
    try {
      return await route(req, ctx || {});
    } catch (e) {
      if (e && e.http) return fail(e.http, "error", e.message);
      console.error(e);
      return fail(500, "server_error", "Something went wrong. Please try again.");
    }
  };
}

// ---- Netlify entry point. Storage is connected on the first request. ----
let app;
export default async (req, context) => {
  if (!app) {
    const { getStore } = await import("@netlify/blobs");
    const mk = (n) => getStore({ name: "digike-" + n, consistency: "strong" });
    app = createApp({
      stores: {
        listings: mk("listings"), photos: mk("photos"), meta: mk("meta"), sellers: mk("sellers"),
        codes: mk("codes"), reports: mk("reports"), limits: mk("limits"),
      },
      env: process.env,
    });
  }
  return app(req, context);
};

export const config = { path: "/api/*" };
