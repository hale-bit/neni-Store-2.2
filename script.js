"use strict";

/* ==========================================================================
   NENI STORE - script.js   (4 parts: paste Part 1, then APPEND Parts 2-4 in order)
   PART 1  Config, roles and permissions, accounts and password hashing, storage,
           categories and subcategories, images, product catalog, data migration  <- this part
   PART 2  UI helpers, login and sign-up, router, catalog and product details
   PART 3  Shopping cart, checkout, orders, tracking, admin dashboard and admin orders
   PART 4  Admin products (with subcategories), import and export, accounts page, app startup

   DATA MODEL (ids connect everything)
   account   { id, username, email, role, status, salt, hash, iterations, createdAt, updatedAt }
             role: admin | manager | staff | customer     status: active | inactive
             Administrator credentials are set up in admin-config.js as salted hashes.
   category  { id, name }
   subcategory  { id, name, categoryId }        see SUBCATEGORIES (fixed list of 46)
   product   { id, sku, name, description, categoryId, subcategoryId, price, stock,
               availability, imageId, createdAt, updatedAt }
   cart      stored as { [accountId]: [ { productId, quantity } ] }
   order     { id, userId, createdAt, updatedAt, status, customer: { name, email, phone,
               address, notes }, paymentMethod, fulfillment, subtotal, deliveryFee, total,
               items: [ { productId, sku, name, imageId, unitPrice, quantity, subtotal } ],
               history: [ { status, at } ] }
   Order items are SNAPSHOTS, so editing or deleting a product never changes old orders.
   ========================================================================== */


/* ==========================================================================
   1. CONFIG  (change store settings here)
   ========================================================================== */
/* The administrator's sign-in details come from admin-config.js (made with
   admin-hash-tool.html). It holds a salted hash, never the password itself.
   If that file is missing the store still works; only the administrator cannot sign in. */
const ADMIN_SETTINGS = (typeof window !== "undefined" && window.NENI_ADMIN && typeof window.NENI_ADMIN === "object") ? window.NENI_ADMIN : {};
const ADDITIONAL_ADMIN_SETTINGS = (typeof window !== "undefined" && Array.isArray(window.NENI_ADDITIONAL_ADMINS))
  ? window.NENI_ADDITIONAL_ADMINS
  : [];

const CONFIG = Object.freeze({
  storeName: "Neni Store",
  currencyLocale: "en-PH",
  currency: "PHP",
  deliveryFee: 35,                  // charged for Cash on Delivery orders (pickup is free)
  lowStockThreshold: 5,             // 1 to 5 units left counts as "low stock"
  pickupLocation: "Dali store, Quezon City, Metro Manila",
  sessionMaxAgeMs: 12 * 60 * 60 * 1000,   // a login lasts 12 hours
  maxImageBytes: 2 * 1024 * 1024,   // 2 MB upload limit
  allowedImageTypes: ["image/jpeg", "image/png", "image/webp"],
  allowedImageExtensions: ["jpg", "jpeg", "png", "webp"],
  dbName: "neni-store-db",
  dbVersion: 1,
  imageStore: "images",
  dataVersion: 3,                   // 3 = accounts, subcategories and JSON-backed catalog
  passwordIterations: 150000,       // how slow password hashing is (higher = harder to guess)
  usernameMinLength: 3,
  usernameMaxLength: 20,
  passwordMinLength: 8,
  passwordMaxLength: 128,
  adminAccount: Object.freeze({
    id: "acc_neni_admin",           // fixed id of the primary administrator
    username: String(ADMIN_SETTINGS.username || "").trim(),
    email: String(ADMIN_SETTINGS.email || "").trim(),
    salt: String(ADMIN_SETTINGS.salt || "").trim(),
    hash: String(ADMIN_SETTINGS.hash || "").trim(),
    iterations: Number(ADMIN_SETTINGS.iterations) || 150000
  }),
  additionalAdminAccounts: Object.freeze(ADDITIONAL_ADMIN_SETTINGS.map(function (admin, index) {
    const settings = admin && typeof admin === "object" ? admin : {};
    return Object.freeze({
      id: String(settings.id || ("acc_neni_admin_" + (index + 2))).trim(),
      username: String(settings.username || "").trim(),
      email: String(settings.email || "").trim(),
      salt: String(settings.salt || "").trim(),
      hash: String(settings.hash || "").trim(),
      iterations: Number(settings.iterations) || 150000
    });
  }))
});

const STORAGE_KEYS = Object.freeze({
  session: "neni.session",
  products: "neni.products",
  categories: "neni.categories",
  carts: "neni.carts",
  orders: "neni.orders",
  accounts: "neni.accounts",
  adminTheme: "neni.adminTheme",
  meta: "neni.meta",
  backupV1: "neni.backup.v1"
});

/* ROLES AND PERMISSIONS
   There are four roles. Administrator roles belong only to accounts configured
   in admin-config.js and can never be assigned to ordinary accounts.
   Every protected action calls can(user, "permission") before it does anything,
   so the rules live in the real save / import / status / role functions, and
   hiding a button is only a convenience. Browser code can still be edited by a
   determined person, so a real site also needs checks on a server. */
const ROLES = Object.freeze({ admin: "admin", manager: "manager", staff: "staff", customer: "customer" });
const ROLE_LABELS = Object.freeze({ admin: "Administrator", manager: "Manager", staff: "Staff", customer: "Customer" });
const ROLE_ORDER = Object.freeze([ROLES.admin, ROLES.manager, ROLES.staff, ROLES.customer]);
const ASSIGNABLE_ROLES = Object.freeze([ROLES.manager, ROLES.staff, ROLES.customer]);   // "admin" is never assignable
const WORKSPACE_ROLES = Object.freeze([ROLES.admin, ROLES.manager, ROLES.staff]);        // roles that use the admin area

const PERMISSIONS = Object.freeze({
  "dashboard.view": Object.freeze([ROLES.admin, ROLES.manager, ROLES.staff]),
  "products.view": Object.freeze([ROLES.admin, ROLES.manager, ROLES.staff]),
  "products.create": Object.freeze([ROLES.admin, ROLES.manager]),
  "products.edit": Object.freeze([ROLES.admin, ROLES.manager]),          // name, price, category, image and so on
  "products.editStock": Object.freeze([ROLES.admin, ROLES.manager, ROLES.staff]),   // stock and availability only
  "products.delete": Object.freeze([ROLES.admin, ROLES.manager]),
  "products.import": Object.freeze([ROLES.admin, ROLES.manager]),
  "products.export": Object.freeze([ROLES.admin, ROLES.manager]),
  "orders.view": Object.freeze([ROLES.admin, ROLES.manager, ROLES.staff]),
  "orders.updateStatus": Object.freeze([ROLES.admin, ROLES.manager, ROLES.staff]),
  "orders.cancel": Object.freeze([ROLES.admin, ROLES.manager]),
  "accounts.view": Object.freeze([ROLES.admin]),
  "accounts.manage": Object.freeze([ROLES.admin])
});

function isValidRole(role) {
  return ROLE_ORDER.indexOf(role) !== -1;
}

function isWorkspaceRole(role) {
  return WORKSPACE_ROLES.indexOf(role) !== -1;
}

function getRoleLabel(role) {
  return ROLE_LABELS[role] || ROLE_LABELS.customer;
}

/* user is the object from getCurrentUser(), or null when nobody is logged in. */
function can(user, permission) {
  if (!user || typeof user.role !== "string") return false;
  const allowed = PERMISSIONS[permission];
  return !!allowed && allowed.indexOf(user.role) !== -1;
}

const PAYMENT_METHODS = Object.freeze({
  cod: { label: "Cash on Delivery", fulfillment: "delivery", deliveryFee: CONFIG.deliveryFee },
  pickup: { label: "Store Pickup / Pay at Store", fulfillment: "pickup", deliveryFee: 0 }
});

/* Order statuses. Keys match the CSS (.status-badge[data-status="..."]). */
const ORDER_STATUS_FLOW = ["pending", "confirmed", "preparing", "ready", "completed"];
const ORDER_STATUS_INFO = {
  pending: { label: "Pending", title: "Order received", desc: "We have received your order. The store will confirm it soon." },
  confirmed: { label: "Confirmed", title: "Order confirmed", desc: "The store has confirmed your order." },
  preparing: { label: "Preparing", title: "Preparing your order", desc: "We're getting everything ready." },
  ready: {
    label: "Ready for Pickup / Out for Delivery",
    delivery: { badge: "Out for delivery", title: "Out for delivery", desc: "Your delivery is on the move." },
    pickup: { badge: "Ready for pickup", title: "Ready for pickup", desc: "Your order is ready at the store." }
  },
  completed: {
    label: "Completed",
    delivery: { badge: "Completed", title: "Delivered", desc: "Your order has arrived." },
    pickup: { badge: "Completed", title: "Picked up", desc: "You have received your order." }
  },
  cancelled: { label: "Cancelled", title: "Order cancelled", desc: "This order was cancelled." }
};

/* label = full name for admin screens, badge = short name for badges,
   title/desc = wording for the customer's tracking page. */
function getStatusInfo(status, fulfillment) {
  const key = ORDER_STATUS_INFO[status] ? status : "pending";
  const info = ORDER_STATUS_INFO[key];
  const variant = info[fulfillment] || info.delivery || info;
  return { key: key, label: info.label, badge: variant.badge || info.label, title: variant.title, desc: variant.desc };
}

function getPaymentLabel(method) {
  return PAYMENT_METHODS[method] ? PAYMENT_METHODS[method].label : String(method || "");
}


/* ==========================================================================
   2. SMALL HELPERS (formatting, text, ids)
   ========================================================================== */
const pesoFormatter = new Intl.NumberFormat(CONFIG.currencyLocale, { style: "currency", currency: CONFIG.currency });
const dateFormatter = new Intl.DateTimeFormat(CONFIG.currencyLocale, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

function formatPeso(amount) {
  const n = Number(amount);
  return pesoFormatter.format(Number.isFinite(n) ? n : 0);
}

function formatDateTime(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : dateFormatter.format(d);
}

function roundMoney(amount) {
  return Math.round((Number(amount) + Number.EPSILON) * 100) / 100;
}

function generateId(prefix) {
  return prefix + "_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

function cleanText(value, maxLength) {
  return String(value == null ? "" : value).replace(/\s+/g, " ").trim().slice(0, maxLength || 500);
}

function normalizeSearch(value) {
  return String(value == null ? "" : value).toLowerCase().replace(/\s+/g, " ").trim();
}

function slugify(value) {
  return normalizeSearch(value).replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}


/* ==========================================================================
   3. LOCAL STORAGE HELPERS
   Every read/write is wrapped so a blocked, full or corrupted storage never
   crashes the app. saveJSON returns false when saving fails; callers should
   show an error toast when that happens.
   ========================================================================== */
let storageChecked = false;
let storageWorks = false;

function storageAvailable() {
  if (storageChecked) return storageWorks;
  storageChecked = true;
  try {
    localStorage.setItem("__neni_test__", "1");
    localStorage.removeItem("__neni_test__");
    storageWorks = true;
  } catch (error) {
    storageWorks = false;
  }
  return storageWorks;
}

function loadJSON(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw === null ? fallback : JSON.parse(raw);
  } catch (error) {
    console.warn("Could not read " + key, error);
    return fallback;
  }
}

function loadList(key) {
  const value = loadJSON(key, []);
  return Array.isArray(value) ? value : [];
}

function saveJSON(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    return true;
  } catch (error) {
    console.error("Could not save " + key, error);
    return false;
  }
}

function removeKey(key) {
  try { localStorage.removeItem(key); } catch (error) { /* ignore */ }
}


/* ==========================================================================
   3B. ACCOUNTS, PASSWORD HASHING AND SIGN-IN
   Accounts live in localStorage under "neni.accounts" (same place as products and
   orders). Passwords are NEVER stored. Each account keeps a random salt and a
   PBKDF2-SHA-256 hash made with the browser's built-in crypto.
   Configured administrator accounts are described in admin-config.js (salt +
   hash only). Their roles always come from this code, never from storage.
   Limits of a browser-only site: anyone who opens DevTools can edit localStorage,
   so this protects against casual use, not against a determined person.
   Real protection needs a server (see the notes at the end of the project).
   ========================================================================== */
const CRYPTO_MESSAGE = "Secure sign-in needs this site to be opened from localhost or https (for example with VS Code Live Server).";
const DUMMY_SALT = "00000000000000000000000000000000";
const RESERVED_USERNAMES = ["admin", "admin2", "administrator", "owner", "manager", "staff", "support", "root", "system", "customer", "guest", "neni", "nenistore", "neni.store", "neni_store"];

function cryptoAvailable() {
  return typeof crypto !== "undefined" && !!crypto.subtle && typeof crypto.subtle.deriveBits === "function" && typeof crypto.getRandomValues === "function";
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
}

function hexToBytes(hex) {
  const text = String(hex || "");
  if (text.length === 0 || text.length % 2 !== 0 || /[^0-9a-f]/i.test(text)) throw new Error("Invalid hex value.");
  const bytes = new Uint8Array(text.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(text.substr(i * 2, 2), 16);
  return bytes;
}

function randomHex(byteCount) {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/* Slow on purpose (many iterations) so guessing passwords from a stolen hash is costly. */
async function hashPassword(password, saltHex, iterations) {
  if (!cryptoAvailable()) throw new Error("crypto-unavailable");
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(String(password)), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations: Number(iterations) },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

function constantTimeEqual(a, b) {
  const x = String(a);
  const y = String(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

/* ---- The administrator account ---- */
function getConfiguredAdminAccounts() {
  return [CONFIG.adminAccount].concat(CONFIG.additionalAdminAccounts);
}

function getAdminConfigById(accountId) {
  return getConfiguredAdminAccounts().find(function (admin) { return admin.id === accountId; }) || null;
}

function isProtectedAdminId(accountId) {
  return !!getAdminConfigById(accountId);
}

function isProtectedAdmin(account) {
  return !!account && isProtectedAdminId(account.id);
}

function isAdminConfigured(admin) {
  if (!admin) return false;
  const hasIdentifier = admin.username.length > 0 || admin.email.indexOf("@") > 0;
  return hasIdentifier && /^[0-9a-f]{16,}$/i.test(admin.salt) && /^[0-9a-f]{64}$/i.test(admin.hash) && admin.iterations >= 10000;
}

/* Role of a stored account. Only explicitly configured admins can be "admin".
   A stored "admin" on any other account is ignored and treated as a customer. */
function getAccountRole(account) {
  if (!account) return ROLES.customer;
  if (isProtectedAdmin(account)) return ROLES.admin;
  return ASSIGNABLE_ROLES.indexOf(account.role) !== -1 ? account.role : ROLES.customer;
}

function isAccountActive(account) {
  return isProtectedAdmin(account) || (!!account && account.status !== "inactive");
}

/* What the rest of the app sees about the logged-in person (never the hash or salt). */
function publicUser(account) {
  return {
    id: account.id,
    name: isProtectedAdmin(account) ? "Neni Admin" : (account.fullName || account.username),
    username: account.username,
    email: account.email || "",
    phone: account.phone || "",
    defaultAddress: account.defaultAddress || "",
    theme: isWorkspaceRole(getAccountRole(account)) ? getAdminTheme() : (account.theme === "dark" ? "dark" : "light"),
    role: getAccountRole(account)
  };
}

/* ---- Reading and saving accounts ---- */
function isAccountRecord(record) {
  return !!record && typeof record === "object" && typeof record.id === "string" && typeof record.username === "string";
}

function getAccounts() {
  return loadList(STORAGE_KEYS.accounts).filter(isAccountRecord);
}

function saveAccounts(list) {
  return saveJSON(STORAGE_KEYS.accounts, list);
}

function getAccountById(accountId) {
  return getAccounts().find(function (a) { return a.id === accountId; }) || null;
}

function updateCustomerSettings(accountId, settings) {
  const actor = getCurrentUser();
  if (!actor || actor.id !== accountId || actor.role !== ROLES.customer) {
    return { ok: false, error: "You can only update your own customer account." };
  }

  const fullName = cleanText(settings.fullName, 80);
  const defaultAddress = cleanText(settings.defaultAddress, 250);
  const phone = cleanText(settings.phone, 20);
  const email = cleanText(settings.email, 120).toLowerCase();
  const theme = settings.theme;
  if (!fullName) return { ok: false, field: "account-full-name", error: "Enter your name." };
  if (!email) return { ok: false, field: "account-email", error: "Enter your email address." };
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { ok: false, field: "account-email", error: "Enter a valid email address." };
  }
  if (phone && (phone.replace(/\D/g, "").length < 7 || !/^[0-9+\-()\s.]+$/.test(phone))) {
    return { ok: false, field: "account-phone", error: "Enter a valid contact number." };
  }
  if (theme !== "light" && theme !== "dark") {
    return { ok: false, error: "Choose either the light or dark theme." };
  }

  const accounts = loadList(STORAGE_KEYS.accounts);
  const index = accounts.findIndex(function (account) {
    return isAccountRecord(account) && account.id === accountId && !isProtectedAdmin(account);
  });
  if (index === -1) return { ok: false, error: "This account no longer exists." };
  if (accounts.some(function (account) {
    return isAccountRecord(account) && account.id !== accountId && account.email &&
      normalizeSearch(account.email) === normalizeSearch(email);
  })) {
    return { ok: false, field: "account-email", error: "That email address is already in use." };
  }

  accounts[index] = Object.assign({}, accounts[index], {
    fullName: fullName,
    defaultAddress: defaultAddress,
    phone: phone,
    email: email,
    theme: theme,
    updatedAt: new Date().toISOString()
  });
  if (!saveAccounts(accounts)) return { ok: false, error: "Could not save your settings. Please try again." };
  return { ok: true, account: accounts[index] };
}

function deleteOwnCustomerAccount(accountId) {
  const actor = getCurrentUser();
  if (!actor || actor.id !== accountId || actor.role !== ROLES.customer) {
    return { ok: false, error: "You can only delete your own customer account." };
  }

  const accounts = loadList(STORAGE_KEYS.accounts);
  const index = accounts.findIndex(function (account) {
    return isAccountRecord(account) && account.id === accountId && !isProtectedAdmin(account);
  });
  if (index === -1) return { ok: false, error: "This account no longer exists." };

  accounts.splice(index, 1);
  if (!saveAccounts(accounts)) return { ok: false, error: "Could not delete your account. Please try again." };

  const carts = loadJSON(STORAGE_KEYS.carts, {});
  if (carts && typeof carts === "object" && !Array.isArray(carts) && Object.prototype.hasOwnProperty.call(carts, accountId)) {
    delete carts[accountId];
    if (!saveJSON(STORAGE_KEYS.carts, carts)) {
      console.error("Account was deleted, but its saved cart could not be removed.");
      return { ok: true, cleanupFailed: true };
    }
  }
  return { ok: true, cleanupFailed: false };
}

/* Customers sign in with their username. The administrator signs in with the configured username or email. */
function findAccountByLogin(identifier) {
  const wanted = normalizeSearch(identifier);
  if (!wanted) return null;
  const isEmail = wanted.indexOf("@") !== -1;
  return getAccounts().find(function (a) {
    if (isEmail) return !!a.email && normalizeSearch(a.email) === wanted;
    if (isProtectedAdmin(a)) {
      const admin = getAdminConfigById(a.id);
      return !!admin && !!admin.username && normalizeSearch(admin.username) === wanted;
    }
    return normalizeSearch(a.username) === wanted;
  }) || null;
}

function isUsernameTaken(username, exceptAccountId) {
  const wanted = normalizeSearch(username);
  return getAccounts().some(function (a) { return a.id !== exceptAccountId && normalizeSearch(a.username) === wanted; });
}

/* Both validators return "" when fine, otherwise a message to show. */
function validateUsername(value) {
  const text = String(value == null ? "" : value).trim();
  if (!text) return "Enter a username.";
  if (text.length < CONFIG.usernameMinLength) return "Username must be at least " + CONFIG.usernameMinLength + " characters.";
  if (text.length > CONFIG.usernameMaxLength) return "Username must be " + CONFIG.usernameMaxLength + " characters or fewer.";
  if (!/^[A-Za-z0-9_.]+$/.test(text)) return "Use only letters, numbers, underscores (_) and periods (.).";
  if (RESERVED_USERNAMES.indexOf(text.toLowerCase()) !== -1) return "That username is not available. Please choose another one.";
  return "";
}

function validatePassword(password) {
  const text = String(password == null ? "" : password);
  if (!text) return "Enter a password.";
  if (text.length < CONFIG.passwordMinLength) return "Password must be at least " + CONFIG.passwordMinLength + " characters.";
  if (text.length > CONFIG.passwordMaxLength) return "Password must be " + CONFIG.passwordMaxLength + " characters or fewer.";
  if (!/[A-Za-z]/.test(text) || !/[0-9]/.test(text)) return "Password must include at least one letter and one number.";
  return "";
}

/* ---- Creating customer accounts ---- */
/* Resolves to { ok: true, account } or { ok: false, field, error }.
   The role is ALWAYS customer here. Nobody can choose a role when signing up. */
async function createCustomerAccount(username, password) {
  const name = String(username == null ? "" : username).trim();
  const usernameError = validateUsername(name);
  if (usernameError) return { ok: false, field: "username", error: usernameError };
  const passwordError = validatePassword(password);
  if (passwordError) return { ok: false, field: "password", error: passwordError };
  const takenMessage = "That username is already taken. Please choose another one.";
  if (isUsernameTaken(name)) return { ok: false, field: "username", error: takenMessage };
  if (!cryptoAvailable()) return { ok: false, field: "", error: CRYPTO_MESSAGE };

  let salt;
  let hash;
  try {
    salt = randomHex(16);
    hash = await hashPassword(password, salt, CONFIG.passwordIterations);
  } catch (error) {
    console.error("Could not secure the password", error);
    return { ok: false, field: "", error: "Could not create your account. Please try again." };
  }

  const list = loadList(STORAGE_KEYS.accounts);   // read again: another tab may have signed up while we were hashing
  const wanted = normalizeSearch(name);
  if (list.some(function (a) { return isAccountRecord(a) && normalizeSearch(a.username) === wanted; })) {
    return { ok: false, field: "username", error: takenMessage };
  }
  const now = new Date().toISOString();
  const account = {
    id: generateId("acc"),
    username: name,
    fullName: "",
    defaultAddress: "",
    phone: "",
    theme: "light",
    email: "",
    role: ROLES.customer,
    status: "active",
    salt: salt,
    hash: hash,
    iterations: CONFIG.passwordIterations,
    createdAt: now,
    updatedAt: now
  };
  list.push(account);
  if (!saveAccounts(list)) return { ok: false, field: "", error: "Could not save your account. Your browser may be blocking site storage." };
  return { ok: true, account: account };
}

/* ---- Signing in ---- */
function getCredentialFor(account) {
  if (isProtectedAdmin(account)) {
    const admin = getAdminConfigById(account.id);
    return isAdminConfigured(admin)
      ? { salt: admin.salt, hash: admin.hash, iterations: admin.iterations }
      : null;
  }
  if (!account || !account.salt || !account.hash) return null;
  return { salt: account.salt, hash: account.hash, iterations: Number(account.iterations) || CONFIG.passwordIterations };
}

/* Resolves to { ok: true, account } or { ok: false, error }.
   The password is checked BEFORE the account status, so a stranger cannot learn
   which usernames exist or which are deactivated. */
async function authenticate(identifier, password) {
  const wrong = { ok: false, error: "Incorrect username or password." };
  if (!cryptoAvailable()) return { ok: false, error: CRYPTO_MESSAGE };
  const account = findAccountByLogin(identifier);
  const credential = getCredentialFor(account) || { salt: DUMMY_SALT, hash: "", iterations: CONFIG.passwordIterations };
  let computed;
  try {
    computed = await hashPassword(password, credential.salt, credential.iterations);
  } catch (error) {
    return wrong;   // a damaged record can never sign in
  }
  if (!account || !credential.hash || !constantTimeEqual(computed, credential.hash)) return wrong;
  if (!isAccountActive(account)) return { ok: false, error: "This account has been deactivated. Please contact the store." };
  return { ok: true, account: account };
}

/* ---- Administrator-only account changes (checked here, not just in the buttons) ---- */
function listAccountsForAdmin() {
  return can(getCurrentUser(), "accounts.view") ? getAccounts() : [];
}

/* Resolves to { ok, error?, account?, unchanged? }. getCurrentUser() comes from Part 2. */
function changeAccountRole(accountId, newRole) {
  const actor = getCurrentUser();
  if (!can(actor, "accounts.manage")) return { ok: false, error: "Only the administrator can change account roles." };
  if (isProtectedAdminId(accountId)) return { ok: false, error: "The administrator account cannot be changed." };
  if (ASSIGNABLE_ROLES.indexOf(newRole) === -1) return { ok: false, error: "That role cannot be assigned." };
  if (actor.id === accountId) return { ok: false, error: "You cannot change your own role." };
  const list = loadList(STORAGE_KEYS.accounts);
  const index = list.findIndex(function (a) { return isAccountRecord(a) && a.id === accountId; });
  if (index === -1) return { ok: false, error: "That account no longer exists." };
  if (getAccountRole(list[index]) === newRole) return { ok: true, account: list[index], unchanged: true };
  list[index] = Object.assign({}, list[index], { role: newRole, updatedAt: new Date().toISOString() });
  if (!saveAccounts(list)) return { ok: false, error: "Could not save the change." };
  return { ok: true, account: list[index] };
}

/* Accounts are deactivated, never deleted, so old orders keep their owner. */
function changeAccountStatus(accountId, makeActive) {
  const actor = getCurrentUser();
  if (!can(actor, "accounts.manage")) return { ok: false, error: "Only the administrator can change account status." };
  if (isProtectedAdminId(accountId)) return { ok: false, error: "The administrator account cannot be deactivated." };
  if (actor.id === accountId) return { ok: false, error: "You cannot deactivate your own account." };
  const list = loadList(STORAGE_KEYS.accounts);
  const index = list.findIndex(function (a) { return isAccountRecord(a) && a.id === accountId; });
  if (index === -1) return { ok: false, error: "That account no longer exists." };
  const status = makeActive ? "active" : "inactive";
  if ((list[index].status === "inactive" ? "inactive" : "active") === status) return { ok: true, account: list[index], unchanged: true };
  list[index] = Object.assign({}, list[index], { status: status, updatedAt: new Date().toISOString() });
  if (!saveAccounts(list)) return { ok: false, error: "Could not save the change." };
  return { ok: true, account: list[index] };
}

/* Creates or repairs each configured administrator without changing customer accounts. */
function ensureAdminAccount() {
  const admins = getConfiguredAdminAccounts().filter(isAdminConfigured);
  if (!admins.length) {
    console.warn("Neni Store: no administrator sign-in is set up yet. Create admin-config.js with admin-hash-tool.html.");
    return false;
  }

  const list = loadList(STORAGE_KEYS.accounts);
  const now = new Date().toISOString();
  const adminIds = {};
  const adminNames = {};
  const adminEmails = {};

  for (let i = 0; i < admins.length; i++) {
    const admin = admins[i];
    const username = admin.username || (admin.id === CONFIG.adminAccount.id ? "admin" : "");
    const usernameKey = normalizeSearch(username);
    const emailKey = normalizeSearch(admin.email);
    if (!usernameKey || adminIds[admin.id] || adminNames[usernameKey] || (emailKey && adminEmails[emailKey])) {
      console.error("Neni Store: configured administrator accounts must have unique IDs, usernames, and emails.");
      return false;
    }
    adminIds[admin.id] = true;
    adminNames[usernameKey] = true;
    if (emailKey) adminEmails[emailKey] = true;
  }

  const conflicts = list.find(function (account) {
    if (!isAccountRecord(account) || adminIds[account.id]) return false;
    const usernameKey = normalizeSearch(account.username);
    const emailKey = normalizeSearch(account.email);
    return !!adminNames[usernameKey] || (!!emailKey && !!adminEmails[emailKey]);
  });
  if (conflicts) {
    console.error("Neni Store: a configured administrator username or email is already used by another account.");
    return false;
  }

  const records = admins.map(function (admin) {
    const username = admin.username || "admin";
    const existing = list.find(function (account) {
      return isAccountRecord(account) && account.id === admin.id;
    });
    const fieldsUnchanged = existing && existing.username === username && existing.email === admin.email &&
      existing.role === ROLES.admin && existing.status === "active";
    return {
      id: admin.id,
      username: username,
      email: admin.email,
      role: ROLES.admin,
      status: "active",
      createdAt: existing ? (existing.createdAt || now) : now,
      updatedAt: fieldsUnchanged ? (existing.updatedAt || now) : now
    };
  });
  const currentAdminRecords = list.filter(function (account) {
    return isAccountRecord(account) && !!adminIds[account.id];
  });
  const unchanged = currentAdminRecords.length === records.length && records.every(function (record) {
    const existing = currentAdminRecords.find(function (account) { return account.id === record.id; });
    return existing && existing.username === record.username && existing.email === record.email &&
      existing.role === record.role && existing.status === record.status;
  });
  if (unchanged) return true;

  const remainingAccounts = list.filter(function (account) {
    return !isAccountRecord(account) || !adminIds[account.id];
  });
  return saveAccounts(records.concat(remainingAccounts));
}


/* ==========================================================================
   4. CATEGORIES AND PRODUCTS (one shared source of truth)
   ========================================================================== */
const DEFAULT_CATEGORIES = [
  { id: "cat_foods", name: "Foods" },
  { id: "cat_drinks", name: "Drinks" },
  { id: "cat_personal-care", name: "Personal Care" },
  { id: "cat_utilities", name: "Utilities" },
  { id: "cat_miscellaneous", name: "Miscellaneous" }
];

function getCategories() {
  return loadList(STORAGE_KEYS.categories);
}

function getCategoryName(categoryId) {
  const found = getCategories().find(function (c) { return c.id === categoryId; });
  return found ? found.name : "Uncategorized";
}

/* Used by the admin product form: finds a category by name or creates a new one. */
function findOrCreateCategory(name) {
  const clean = cleanText(name, 40);
  if (!clean) return null;
  const categories = getCategories();
  const wanted = normalizeSearch(clean);
  const existing = categories.find(function (c) { return normalizeSearch(c.name) === wanted; });
  if (existing) return existing;
  if (!can(getCurrentUser(), "products.edit")) return null;
  let id = "cat_" + (slugify(clean) || generateId("c"));
  if (categories.some(function (c) { return c.id === id; })) id = generateId("cat");
  const category = { id: id, name: clean };
  categories.push(category);
  return saveJSON(STORAGE_KEYS.categories, categories) ? category : null;
}

function getProducts() {
  return loadList(STORAGE_KEYS.products);
}

function saveProducts(list) {
  return saveJSON(STORAGE_KEYS.products, list);
}

function getProductById(productId) {
  return getProducts().find(function (p) { return p.id === productId; }) || null;
}

function isSkuTaken(sku, exceptProductId) {
  const wanted = normalizeSearch(sku);
  if (!wanted) return false;
  return getProducts().some(function (p) { return p.id !== exceptProductId && normalizeSearch(p.sku) === wanted; });
}

function addProduct(data) {
  if (!can(getCurrentUser(), "products.create")) return null;   // checked here, not only in the buttons
  const now = new Date().toISOString();
  const product = Object.assign({ imageId: null }, data, { id: generateId("p"), createdAt: now, updatedAt: now });
  const list = getProducts();
  list.push(product);
  return saveProducts(list) ? product : null;
}

function updateProduct(productId, changes) {
  const user = getCurrentUser();
  if (!can(user, "products.edit")) {
    if (!can(user, "products.editStock")) return null;
    // Staff may only change stock and availability. Anything else is ignored.
    const allowed = {};
    ["stock", "availability"].forEach(function (key) { if (changes && key in changes) allowed[key] = changes[key]; });
    changes = allowed;
  }
  const list = getProducts();
  const index = list.findIndex(function (p) { return p.id === productId; });
  if (index === -1) return null;
  const old = list[index];
  list[index] = Object.assign({}, old, changes, { id: old.id, createdAt: old.createdAt, updatedAt: new Date().toISOString() });
  return saveProducts(list) ? list[index] : null;
}

function getDeletedProductKeys() {
  const meta = loadJSON(STORAGE_KEYS.meta, {});
  return meta && Array.isArray(meta.deletedProductKeys) ? meta.deletedProductKeys : [];
}

function markProductDeleted(product) {
  if (!product) return;
  const meta = loadJSON(STORAGE_KEYS.meta, {}) || {};
  const keys = new Set(Array.isArray(meta.deletedProductKeys) ? meta.deletedProductKeys : []);
  if (product.id) keys.add("id:" + product.id);
  if (product.sku) keys.add("sku:" + normalizeSearch(product.sku));
  meta.deletedProductKeys = Array.from(keys);
  saveJSON(STORAGE_KEYS.meta, meta);
}

function removeProduct(productId) {
  if (!can(getCurrentUser(), "products.delete")) return false;
  const list = getProducts();
  const target = list.find(function (p) { return p.id === productId; });
  if (!target) return false;
  const next = list.filter(function (p) { return p.id !== productId; });
  if (!saveProducts(next)) return false;
  markProductDeleted(target);
  return true;
}

/* SUBCATEGORIES (predefined, numbered 1 to 46 in the order the store listed them).
   Each one belongs to one of the five main categories above. A product stores only
   the small subcategoryId, the same way it stores categoryId. Products without a
   subcategory keep working. */
const SUBCATEGORIES = Object.freeze([
  { id: "sub_rice-grains", name: "Rice & Grains", categoryId: "cat_foods" },
  { id: "sub_seasonings", name: "Seasonings", categoryId: "cat_foods" },
  { id: "sub_spices", name: "Spices", categoryId: "cat_foods" },
  { id: "sub_cooking-oil", name: "Cooking Oil", categoryId: "cat_foods" },
  { id: "sub_salt-sugar", name: "Salt & Sugar", categoryId: "cat_foods" },
  { id: "sub_condiments", name: "Condiments", categoryId: "cat_foods" },
  { id: "sub_sauces-spreads", name: "Sauces & Spreads", categoryId: "cat_foods" },
  { id: "sub_canned-goods", name: "Canned Goods", categoryId: "cat_foods" },
  { id: "sub_instant-noodles", name: "Instant Noodles", categoryId: "cat_foods" },
  { id: "sub_pasta-vermicelli", name: "Pasta & Vermicelli", categoryId: "cat_foods" },
  { id: "sub_biscuits-crackers", name: "Biscuits & Crackers", categoryId: "cat_foods" },
  { id: "sub_snacks-chips", name: "Snacks & Chips", categoryId: "cat_foods" },
  { id: "sub_candies-chocolates", name: "Candies & Chocolates", categoryId: "cat_foods" },
  { id: "sub_bread-bakery", name: "Bread & Bakery", categoryId: "cat_foods" },
  { id: "sub_breakfast-foods", name: "Breakfast Foods", categoryId: "cat_foods" },
  { id: "sub_dairy-products", name: "Dairy Products", categoryId: "cat_foods" },
  { id: "sub_milk-milk-powder", name: "Milk & Milk Powder", categoryId: "cat_drinks" },
  { id: "sub_coffee", name: "Coffee", categoryId: "cat_drinks" },
  { id: "sub_tea-chocolate-drinks", name: "Tea & Chocolate Drinks", categoryId: "cat_drinks" },
  { id: "sub_beverages", name: "Beverages", categoryId: "cat_drinks" },
  { id: "sub_bottled-water", name: "Bottled Water", categoryId: "cat_drinks" },
  { id: "sub_juice-powdered-drinks", name: "Juice & Powdered Drinks", categoryId: "cat_drinks" },
  { id: "sub_frozen-foods", name: "Frozen Foods", categoryId: "cat_foods" },
  { id: "sub_ice-ice-candy", name: "Ice & Ice Candy", categoryId: "cat_foods" },
  { id: "sub_personal-care", name: "Personal Care", categoryId: "cat_personal-care" },
  { id: "sub_bath-body", name: "Bath & Body", categoryId: "cat_personal-care" },
  { id: "sub_shampoo-conditioner", name: "Shampoo & Conditioner", categoryId: "cat_personal-care" },
  { id: "sub_oral-care", name: "Oral Care", categoryId: "cat_personal-care" },
  { id: "sub_feminine-care", name: "Feminine Care", categoryId: "cat_personal-care" },
  { id: "sub_baby-care", name: "Baby Care", categoryId: "cat_personal-care" },
  { id: "sub_diapers-baby-wipes", name: "Diapers & Baby Wipes", categoryId: "cat_personal-care" },
  { id: "sub_tissue-paper-products", name: "Tissue & Paper Products", categoryId: "cat_personal-care" },
  { id: "sub_cleaning-supplies", name: "Cleaning Supplies", categoryId: "cat_utilities" },
  { id: "sub_laundry-supplies", name: "Laundry Supplies", categoryId: "cat_utilities" },
  { id: "sub_dishwashing-supplies", name: "Dishwashing Supplies", categoryId: "cat_utilities" },
  { id: "sub_household-essentials", name: "Household Essentials", categoryId: "cat_utilities" },
  { id: "sub_insect-repellents", name: "Insect Repellents", categoryId: "cat_utilities" },
  { id: "sub_air-fresheners", name: "Air Fresheners", categoryId: "cat_utilities" },
  { id: "sub_kitchen-supplies", name: "Kitchen Supplies", categoryId: "cat_utilities" },
  { id: "sub_disposable-products", name: "Disposable Products", categoryId: "cat_utilities" },
  { id: "sub_school-office-supplies", name: "School & Office Supplies", categoryId: "cat_miscellaneous" },
  { id: "sub_batteries-electronics", name: "Batteries & Electronics", categoryId: "cat_miscellaneous" },
  { id: "sub_pet-supplies", name: "Pet Supplies", categoryId: "cat_miscellaneous" },
  { id: "sub_first-aid-basic-medicine", name: "First Aid & Basic Medicine", categoryId: "cat_miscellaneous" },
  { id: "sub_tobacco-products", name: "Tobacco Products", categoryId: "cat_miscellaneous" },
  { id: "sub_alcoholic-beverages", name: "Alcoholic Beverages", categoryId: "cat_miscellaneous" }
].map(function (s) { return Object.freeze(s); }));

function getSubcategories(categoryId) {
  return categoryId ? SUBCATEGORIES.filter(function (s) { return s.categoryId === categoryId; }) : SUBCATEGORIES.slice();
}

function getSubcategoryById(subcategoryId) {
  return SUBCATEGORIES.find(function (s) { return s.id === subcategoryId; }) || null;
}

/* "" when the product has no subcategory. */
function getSubcategoryName(subcategoryId) {
  const found = getSubcategoryById(subcategoryId);
  return found ? found.name : "";
}

/* A subcategory is only valid under the category it belongs to. */
function subcategoryBelongsTo(subcategoryId, categoryId) {
  const found = getSubcategoryById(subcategoryId);
  return !!found && found.categoryId === categoryId;
}

/* Used by import: accepts a name ("Rice & Grains", "rice and grains") or an id ("sub_rice-grains"). */
function findSubcategory(value) {
  const key = normalizeSearch(value).replace(/&/g, "and").replace(/[^a-z0-9]+/g, " ").trim();
  if (!key) return null;
  return SUBCATEGORIES.find(function (s) {
    return normalizeSearch(s.id) === normalizeSearch(value) || normalizeSearch(s.name).replace(/&/g, "and").replace(/[^a-z0-9]+/g, " ").trim() === key;
  }) || null;
}

/* A product can only be bought when it is marked Available AND has stock. */
function isPurchasable(product) {
  return !!product && product.availability === "available" && Number(product.stock) > 0;
}

function getMaxOrderQty(product) {
  return isPurchasable(product) ? Math.floor(Number(product.stock)) : 0;
}

/* Returns "in", "low" or "out" (matches data-state in the CSS). */
function getStockState(product) {
  if (!isPurchasable(product)) return "out";
  return Number(product.stock) <= CONFIG.lowStockThreshold ? "low" : "in";
}

function getStockLabel(product) {
  const state = getStockState(product);
  if (state === "out") return "Out of stock";
  if (state === "low") return "Only " + Math.floor(Number(product.stock)) + " left";
  return "In stock \u00b7 " + Math.floor(Number(product.stock)) + " available";
}

/* For the admin table badge. status matches .status-badge[data-status]. */
function getAvailabilityInfo(product) {
  const state = getStockState(product);
  if (state === "out") return { status: "out_of_stock", label: "Out of stock" };
  if (state === "low") return { status: "low_stock", label: "Low stock" };
  return { status: "available", label: "Available" };
}


/* ==========================================================================
   5. IMAGES: placeholder, IndexedDB storage and validation
   Uploaded image files live in IndexedDB. Products and order snapshots only
   store a small imageId that points to the file.
   ========================================================================== */
const PLACEHOLDER_COLORS = ["#dfece3", "#fde9d9", "#e4ecf7", "#f3e9f7", "#fbf1cf", "#e5f1ee"];
const MIME_BY_EXTENSION = { jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp" };
const placeholderCache = new Map();

/* A picture drawn in code (no image file needed) used when a product has no image. */
function makePlaceholder(name) {
  const label = String(name || "");
  if (placeholderCache.has(label)) return placeholderCache.get(label);
  const words = label.replace(/[^A-Za-z0-9 ]+/g, " ").trim().split(/\s+/).filter(Boolean);
  const initials = ((words[0] || "N").charAt(0) + (words[1] ? words[1].charAt(0) : "")).toUpperCase();
  let hash = 0;
  for (let i = 0; i < label.length; i++) hash = (hash * 31 + label.charCodeAt(i)) >>> 0;
  const color = PLACEHOLDER_COLORS[hash % PLACEHOLDER_COLORS.length];
  const svg = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 200 200'><rect width='200' height='200' fill='" + color + "'/>" +
    "<text x='100' y='122' font-family='Arial,sans-serif' font-size='64' font-weight='700' text-anchor='middle' fill='#1d4634' fill-opacity='0.5'>" + initials + "</text></svg>";
  const uri = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
  placeholderCache.set(label, uri);
  return uri;
}

let imageDbPromise = null;

function openImageDb() {
  if (imageDbPromise) return imageDbPromise;
  imageDbPromise = new Promise(function (resolve, reject) {
    if (!("indexedDB" in window)) { reject(new Error("IndexedDB is not available in this browser.")); return; }
    let request;
    try { request = indexedDB.open(CONFIG.dbName, CONFIG.dbVersion); } catch (error) { reject(error); return; }
    request.onupgradeneeded = function () {
      const db = request.result;
      if (!db.objectStoreNames.contains(CONFIG.imageStore)) db.createObjectStore(CONFIG.imageStore, { keyPath: "id" });
    };
    request.onsuccess = function () {
      const db = request.result;
      db.onversionchange = function () { db.close(); imageDbPromise = null; };
      resolve(db);
    };
    request.onerror = function () { reject(request.error || new Error("Could not open the image database.")); };
    request.onblocked = function () { reject(new Error("The image database is blocked by another tab.")); };
  });
  imageDbPromise.catch(function () { imageDbPromise = null; });   // allow a retry later
  return imageDbPromise;
}

/* Runs one IndexedDB request. fn receives the object store and returns a request. */
function idbRun(mode, fn) {
  return openImageDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      const tx = db.transaction(CONFIG.imageStore, mode);
      let result;
      const request = fn(tx.objectStore(CONFIG.imageStore));
      if (request) request.onsuccess = function () { result = request.result; };
      tx.oncomplete = function () { resolve(result); };
      tx.onerror = function () { reject(tx.error); };
      tx.onabort = function () { reject(tx.error || new Error("Image database transaction aborted.")); };
    });
  });
}

function getFileExtension(fileName) {
  const parts = String(fileName || "").toLowerCase().split(".");
  return parts.length > 1 ? parts.pop() : "";
}

function canDecodeImage(file) {
  return new Promise(function (resolve) {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = function () { URL.revokeObjectURL(url); resolve(img.naturalWidth > 0); };
    img.onerror = function () { URL.revokeObjectURL(url); resolve(false); };
    img.src = url;
  });
}

/* Resolves to "" when the file is fine, otherwise to an error message to show. */
async function validateImageFile(file) {
  if (!file) return "";
  const extension = getFileExtension(file.name);
  if (!CONFIG.allowedImageExtensions.includes(extension) || (file.type && !CONFIG.allowedImageTypes.includes(file.type))) {
    return "Please choose a JPG, JPEG, PNG or WEBP image.";
  }
  if (file.size === 0) return "That file is empty.";
  if (file.size > CONFIG.maxImageBytes) {
    return "That image is too large. The maximum size is " + (CONFIG.maxImageBytes / 1024 / 1024) + " MB.";
  }
  if (!(await canDecodeImage(file))) return "That file could not be read as an image. Try a different one.";
  return "";
}

/* Saves a validated file in IndexedDB and resolves to its new imageId. */
async function saveImageFile(file) {
  const type = file.type || MIME_BY_EXTENSION[getFileExtension(file.name)] || "application/octet-stream";
  const id = generateId("img");
  const record = { id: id, blob: new Blob([file], { type: type }), type: type, name: file.name, size: file.size, createdAt: new Date().toISOString() };
  await idbRun("readwrite", function (store) { return store.put(record); });
  return id;
}

const imageUrlCache = new Map();     // imageId -> blob URL
const imageUrlLoading = new Map();   // imageId -> promise (avoids loading one image twice)
const ASSET_IMAGE_EXTENSIONS = ["jpg", "jpeg", "png", "webp"];
const skuImageUrlCache = new Map();  // cacheKey -> asset URL or null
const skuImageLoading = new Map();   // cacheKey -> promise

function probeImageUrl(url) {
  return new Promise(function (resolve) {
    if (!url || typeof Image === "undefined") { resolve(null); return; }
    const img = new Image();
    img.onload = function () { resolve(img.naturalWidth > 0 ? url : null); };
    img.onerror = function () { resolve(null); };
    img.src = url;
  });
}

/* Looks for assets/images/<SKU>.<ext> (or an explicit preferredPath). */
function getSkuAssetImageUrl(sku, preferredPath) {
  const cleanSku = String(sku || "").trim();
  const cleanPref = String(preferredPath || "").trim();
  if (!cleanSku && !cleanPref) return Promise.resolve(null);
  const cacheKey = cleanSku + "|" + cleanPref;
  if (skuImageUrlCache.has(cacheKey)) return Promise.resolve(skuImageUrlCache.get(cacheKey));
  if (skuImageLoading.has(cacheKey)) return skuImageLoading.get(cacheKey);

  const candidates = [];
  if (cleanPref) candidates.push(cleanPref);
  if (cleanSku) {
    const encoded = encodeURIComponent(cleanSku);
    ASSET_IMAGE_EXTENSIONS.forEach(function (ext) {
      const url = "assets/images/" + encoded + "." + ext;
      if (candidates.indexOf(url) === -1) candidates.push(url);
    });
  }

  const job = (async function () {
    for (let i = 0; i < candidates.length; i++) {
      const found = await probeImageUrl(candidates[i]);
      if (found) {
        skuImageUrlCache.set(cacheKey, found);
        return found;
      }
    }
    skuImageUrlCache.set(cacheKey, null);
    return null;
  })().finally(function () {
    skuImageLoading.delete(cacheKey);
  });

  skuImageLoading.set(cacheKey, job);
  return job;
}

function getImageUrl(imageId) {
  if (!imageId) return Promise.resolve(null);
  if (imageUrlCache.has(imageId)) return Promise.resolve(imageUrlCache.get(imageId));
  if (imageUrlLoading.has(imageId)) return imageUrlLoading.get(imageId);
  const job = idbRun("readonly", function (store) { return store.get(imageId); })
    .then(function (record) {
      if (!record || !record.blob) return null;
      const url = URL.createObjectURL(record.blob);
      imageUrlCache.set(imageId, url);
      return url;
    })
    .catch(function () { return null; })
    .finally(function () { imageUrlLoading.delete(imageId); });
  imageUrlLoading.set(imageId, job);
  return job;
}

/* Shows an image in an <img>. Checks IndexedDB imageId first, then assets/images/<SKU>.<ext>, else placeholder. */
function setImage(imgElement, imageId, label, sku, preferredPath) {
  if (!imgElement) return;
  imgElement.alt = label || "";
  const cached = imageId ? imageUrlCache.get(imageId) : null;
  if (cached) { imgElement.dataset.imageId = imageId; imgElement.src = cached; return; }

  const skuKey = String(sku || "").trim() + "|" + String(preferredPath || "").trim();
  const cachedSku = skuKey !== "|" ? skuImageUrlCache.get(skuKey) : null;
  if (!imageId && cachedSku) {
    delete imgElement.dataset.imageId;
    imgElement.dataset.skuKey = skuKey;
    imgElement.src = cachedSku;
    return;
  }

  imgElement.src = makePlaceholder(label);
  const token = String(imageId || "") + ":" + skuKey;
  imgElement.dataset.imageToken = token;
  if (imageId) imgElement.dataset.imageId = imageId;
  else delete imgElement.dataset.imageId;

  if (imageId) {
    getImageUrl(imageId).then(function (url) {
      if (imgElement.dataset.imageToken !== token) return;
      if (url) { imgElement.src = url; return; }
      if (skuKey !== "|") {
        getSkuAssetImageUrl(sku, preferredPath).then(function (skuUrl) {
          if (skuUrl && imgElement.dataset.imageToken === token) imgElement.src = skuUrl;
        });
      }
    });
  } else if (skuKey !== "|") {
    getSkuAssetImageUrl(sku, preferredPath).then(function (skuUrl) {
      if (skuUrl && imgElement.dataset.imageToken === token) imgElement.src = skuUrl;
    });
  }
}

async function deleteImage(imageId) {
  if (!imageId) return false;
  const url = imageUrlCache.get(imageId);
  if (url) { URL.revokeObjectURL(url); imageUrlCache.delete(imageId); }
  try {
    await idbRun("readwrite", function (store) { return store.delete(imageId); });
    return true;
  } catch (error) {
    return false;
  }
}

async function clearAllImages() {
  imageUrlCache.forEach(function (url) { URL.revokeObjectURL(url); });
  imageUrlCache.clear();
  try {
    await idbRun("readwrite", function (store) { return store.clear(); });
    return true;
  } catch (error) {
    return false;
  }
}

/* An image is "in use" if an order snapshot or another product still points to it. */
function isImageInUse(imageId, exceptProductId) {
  if (!imageId) return false;
  const inOrders = loadList(STORAGE_KEYS.orders).some(function (order) {
    return Array.isArray(order.items) && order.items.some(function (item) { return item.imageId === imageId; });
  });
  const inProducts = getProducts().some(function (p) { return p.id !== exceptProductId && p.imageId === imageId; });
  return inOrders || inProducts;
}

/* Used when replacing or deleting a product image. Keeps files that old orders still show. */
async function deleteImageIfUnused(imageId, exceptProductId) {
  if (!imageId || isImageInUse(imageId, exceptProductId)) return false;
  return deleteImage(imageId);
}


/* Called once at startup (Part 4). Initializes store data and removes legacy demo products. */
function ensureSeeded() {
  if (!storageAvailable()) return false;
  const hadProducts = Array.isArray(loadJSON(STORAGE_KEYS.products, null));
  if (!hadProducts && !saveJSON(STORAGE_KEYS.products, [])) return false;
  if (!Array.isArray(loadJSON(STORAGE_KEYS.categories, null))) {
    saveJSON(STORAGE_KEYS.categories, DEFAULT_CATEGORIES.map(function (c) { return Object.assign({}, c); }));
  }
  if (!Array.isArray(loadJSON(STORAGE_KEYS.orders, null))) saveJSON(STORAGE_KEYS.orders, []);
  const carts = loadJSON(STORAGE_KEYS.carts, null);
  if (!carts || typeof carts !== "object" || Array.isArray(carts)) saveJSON(STORAGE_KEYS.carts, {});
  if (!loadJSON(STORAGE_KEYS.meta, null)) {
    // Products that already existed come from before accounts and subcategories (version 1).
    saveJSON(STORAGE_KEYS.meta, { dataVersion: hadProducts ? 1 : CONFIG.dataVersion, createdAt: new Date().toISOString() });
  }
  migrateData();
  return true;
}

/* DATA MIGRATION. Safe to run on every start (it does nothing once data is up to date).
   Version 1 -> 2:
   - keeps one copy of the old products in "neni.backup.v1" (only once, before changing anything)
   - creates the accounts list and configured administrator records
   Version 3 removes the old hard-coded demo products while preserving real products and orders. */
function migrateData() {
  if (!storageAvailable()) return false;
  const meta = loadJSON(STORAGE_KEYS.meta, null);
  const fromVersion = meta && Number(meta.dataVersion) > 0 ? Number(meta.dataVersion) : 1;

  if (!Array.isArray(loadJSON(STORAGE_KEYS.accounts, null))) saveJSON(STORAGE_KEYS.accounts, []);

  if (fromVersion < 2) {
    const products = getProducts();
    if (loadJSON(STORAGE_KEYS.backupV1, null) === null &&
        !saveJSON(STORAGE_KEYS.backupV1, { savedAt: new Date().toISOString(), dataVersion: fromVersion, products: products })) {
      ensureAdminAccount();
      return false;   // no backup, so leave the old products untouched
    }
  }

  const products = getProducts();
  const realProducts = products.filter(function (product) { return !product || product.isSample !== true; });
  if (realProducts.length !== products.length && !saveProducts(realProducts)) return false;
  if (fromVersion < CONFIG.dataVersion &&
      !saveJSON(STORAGE_KEYS.meta, Object.assign({}, meta || {}, { dataVersion: CONFIG.dataVersion, migratedAt: new Date().toISOString() }))) {
    return false;
  }

  ensureAdminAccount();
  return true;
}

/* Loads products from the project JSON catalog and merges them with non-demo local edits. */
async function syncProductsFromAssetStore() {
  try {
    if (typeof fetch !== "function") throw new Error("This browser does not support fetch.");
    if (!storageAvailable()) throw new Error("Browser storage is unavailable.");
    const response = await fetch("assets/store/products.json", { cache: "no-store" });
    if (!response.ok) throw new Error("Product catalog request failed with status " + response.status + ".");
    const remote = await response.json();
    if (!Array.isArray(remote)) throw new Error("Product catalog must contain a JSON array.");

    const storedProducts = getProducts();
    const existing = storedProducts.filter(function (product) { return !product || product.isSample !== true; });
    const byId = new Map();
    const bySku = new Map();
    existing.forEach(function (p, i) {
      if (p && p.id) byId.set(p.id, i);
      if (p && p.sku) bySku.set(normalizeSearch(p.sku), i);
    });

    const deletedKeys = new Set(getDeletedProductKeys());
    let changed = false;
    remote.forEach(function (item) {
      if (!item || typeof item !== "object" || !item.id) return;
      const skuKey = item.sku ? normalizeSearch(item.sku) : "";
      if (deletedKeys.has("id:" + item.id) || (skuKey && deletedKeys.has("sku:" + skuKey))) return;
      const matchIdx = byId.has(item.id) ? byId.get(item.id) : (skuKey && bySku.has(skuKey) ? bySku.get(skuKey) : -1);
      if (matchIdx === -1) {
        existing.push(item);
        changed = true;
      } else if (!existing[matchIdx].image && item.image) {
        existing[matchIdx] = Object.assign({}, existing[matchIdx], { image: item.image });
        changed = true;
      }
    });

    if (changed || existing.length !== storedProducts.length) {
      if (!saveProducts(existing)) throw new Error("Could not save the product catalog to browser storage.");
    }
    return true;
  } catch (error) {
    console.error("Could not load assets/store/products.json.", error);
    return false;
  }
}

/* ======================= END OF PART 1 OF 4 ======================= */

/* ==========================================================================
   PART 2 OF 4   Interface helpers, login and sign-up, router, catalog, product details
   APPEND this below the "END OF PART 1 OF 4" line in script.js.

   This part calls functions that the next parts provide:
     Part 3: initCommerce, addToCart(productId, quantity) -> true/false,
             getCartQuantity(productId), updateCartCount, renderCart, renderCheckout,
             renderConfirmation(orderId), renderMyOrders, renderTracking(orderId),
             renderAdminDashboard, renderAdminOrders
     Part 4: renderAdminProducts, renderAdminAccounts, and the startup code, which runs
             ensureSeeded(), initInterface(), initCommerce(), its own setup, startRouter()
   A render function can run again while its page is open, so it must keep typed input.
   ========================================================================== */


/* ==========================================================================
   7. INTERFACE HELPERS (shared by every page)
   ========================================================================== */
const SVG_NS = "http://www.w3.org/2000/svg";
const MAX_TOASTS = 4;

function byId(id) {
  return document.getElementById(id);
}

function createElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

/* An icon from the sprite at the top of index.html, for example createIcon("info"). */
function createIcon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", "#icon-" + name);
  svg.appendChild(use);
  return svg;
}

/* Copies a <template> from index.html. Elements inside it are found with getPart(). */
function cloneTemplate(templateId) {
  return byId(templateId).content.firstElementChild.cloneNode(true);
}

function getPart(root, role) {
  return root.querySelector('[data-role="' + role + '"]');
}

function setText(id, value) {
  const element = byId(id);
  if (element) element.textContent = value == null ? "" : String(value);
}

function pluralize(count, word) {
  return count + " " + word + (count === 1 ? "" : "s");
}

function setStatusBadge(element, status, fulfillment) {
  const info = getStatusInfo(status, fulfillment);
  element.dataset.status = info.key;
  element.textContent = info.badge;
}

/* type: "info", "success", "warning" or "error" */
function createNotice(type, message) {
  const icons = { info: "info", success: "check-circle", warning: "alert", error: "x-circle" };
  const kind = icons[type] ? type : "info";
  const notice = createElement("p", "notice notice--" + kind);
  notice.appendChild(createIcon(icons[kind]));
  notice.appendChild(createElement("span", "", message));
  return notice;
}

/* options: [ { value, label } ]. Keeps selectedValue when it is still in the list. */
function fillSelect(select, options, selectedValue) {
  select.replaceChildren(...options.map(function (o) { return new Option(o.label, o.value); }));
  const found = options.some(function (o) { return o.value === selectedValue; });
  select.value = found ? selectedValue : (options.length ? options[0].value : "");
}

function scrollToElement(element) {
  const header = document.querySelector(".site-header");
  const headerHeight = header ? header.offsetHeight : 0;
  const top = element.getBoundingClientRect().top + window.scrollY - headerHeight - 12;
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  window.scrollTo({ top: Math.max(0, top), behavior: calm ? "auto" : "smooth" });
}

/* ---- Toast notifications ---- */
/* An open dialog covers the rest of the page, so the toast area moves into it. */
function placeToastRegion() {
  const region = byId("toast-region");
  const openDialogs = document.querySelectorAll("dialog[open]");
  const host = openDialogs.length ? openDialogs[openDialogs.length - 1] : document.body;
  if (region && region.parentNode !== host) host.appendChild(region);
}

/* type: "success", "error" or "info" */
function showToast(message, type) {
  const region = byId("toast-region");
  if (!region) return;
  placeToastRegion();
  const kind = type || "info";
  const toast = createElement("div", "toast toast--" + kind, message);
  toast.setAttribute("role", kind === "error" ? "alert" : "status");
  region.appendChild(toast);
  while (region.children.length > MAX_TOASTS) region.firstElementChild.remove();
  setTimeout(function () {
    toast.classList.add("is-leaving");
    setTimeout(function () { toast.remove(); }, 300);
  }, kind === "error" ? 6000 : 3500);
}

/* ---- Forms ---- */
function setFieldError(fieldId, message) {
  const slot = document.querySelector('[data-error-for="' + fieldId + '"]');
  if (slot) slot.textContent = message || "";
  const input = byId(fieldId);
  if (!input) return;
  if (message) input.setAttribute("aria-invalid", "true");
  else input.removeAttribute("aria-invalid");
}

function clearFieldErrors(container) {
  container.querySelectorAll("[data-error-for]").forEach(function (slot) { slot.textContent = ""; });
  container.querySelectorAll("[aria-invalid]").forEach(function (input) { input.removeAttribute("aria-invalid"); });
}

function focusFirstInvalid(container) {
  const input = container.querySelector('[aria-invalid="true"]');
  if (input) input.focus();
}

/* For the .form-error boxes. An empty message hides the box. */
function setFormError(id, message) {
  const box = byId(id);
  if (!box) return;
  box.textContent = message || "";
  box.hidden = !message;
}

function setBusy(button, busy) {
  if (!button) return;
  button.disabled = busy;
  button.classList.toggle("is-busy", busy);
  button.setAttribute("aria-busy", String(busy));
}

/* ---- Dialogs ---- */
function openDialog(dialogId) {
  const dialog = byId(dialogId);
  if (dialog && !dialog.open) dialog.showModal();
  placeToastRegion();
}

function closeDialog(dialogId) {
  const dialog = byId(dialogId);
  if (dialog && dialog.open) dialog.close();
  placeToastRegion();
}

function closeAllDialogs() {
  document.querySelectorAll("dialog[open]").forEach(function (dialog) { dialog.close(); });
  placeToastRegion();
}

let confirmResolve = null;

/* const yes = await confirmAction({ title, message, confirmLabel, danger });
   danger: false gives a green button instead of a red one. */
function confirmAction(options) {
  const settings = options || {};
  if (confirmResolve) confirmResolve(false);
  return new Promise(function (resolve) {
    confirmResolve = resolve;
    setText("confirm-title", settings.title || "Are you sure?");
    setText("confirm-message", settings.message || "");
    const ok = byId("confirm-ok");
    ok.textContent = settings.confirmLabel || "Confirm";
    ok.className = "btn " + (settings.danger === false ? "btn--primary" : "btn--danger");
    openDialog("confirm-dialog");
    byId("confirm-cancel").focus();
  });
}

function answerConfirm(answer) {
  const resolve = confirmResolve;
  confirmResolve = null;
  closeDialog("confirm-dialog");
  if (resolve) resolve(answer);
}

function initDialogs() {
  document.addEventListener("click", function (event) {
    const closer = event.target.closest("[data-close-modal]");
    const dialog = closer ? closer.closest("dialog") : null;
    if (dialog) dialog.close();
  });
  document.querySelectorAll("dialog").forEach(function (dialog) {
    dialog.addEventListener("close", placeToastRegion);
  });
  byId("confirm-ok").addEventListener("click", function () { answerConfirm(true); });
  byId("confirm-cancel").addEventListener("click", function () { answerConfirm(false); });
  const confirmBox = byId("confirm-dialog");
  confirmBox.addEventListener("close", function () {
    if (!confirmBox.open) answerConfirm(false);   // closed with the Escape key
  });
}


/* ==========================================================================
   8. SESSION, LOGIN, SIGN-UP AND LOGOUT
   The session stores only the account id and an expiry time. The role and status
   are read from the account every time, so changes apply immediately.
   ========================================================================== */
let authInProgress = false;
let pendingCartAction = null;

function startSession(account) {
  return saveJSON(STORAGE_KEYS.session, { userId: account.id, expiresAt: Date.now() + CONFIG.sessionMaxAgeMs });
}

function endSession() {
  removeKey(STORAGE_KEYS.session);
}

/* The logged-in person, or null. Ends sessions that are expired or no longer allowed. */
function getCurrentUser() {
  const session = loadJSON(STORAGE_KEYS.session, null);
  if (!session) return null;
  const alive = typeof session.userId === "string" && Number(session.expiresAt) > Date.now();
  const account = alive ? getAccountById(session.userId) : null;
  if (!account || !isAccountActive(account)) {
    endSession();
    return null;
  }
  if (!isProtectedAdmin(account) && !getCredentialFor(account)) {
    endSession();
    return null;
  }
  return publicUser(account);
}

/* mode: "login" or "register" */
function showAuthMode(mode) {
  byId("login-mode").hidden = mode !== "login";
  byId("register-mode").hidden = mode !== "register";
}

function setPasswordVisible(buttonId, iconId, inputIds, visible) {
  inputIds.forEach(function (id) { byId(id).type = visible ? "text" : "password"; });
  const button = byId(buttonId);
  button.setAttribute("aria-pressed", String(visible));
  button.setAttribute("aria-label", visible ? "Hide password" : "Show password");
  byId(iconId).setAttribute("href", visible ? "#icon-eye-off" : "#icon-eye");
}

const PASSWORD_TOGGLES = [
  { button: "btn-toggle-password", icon: "password-toggle-icon", inputs: ["login-password"] },
  { button: "btn-toggle-reg-password", icon: "reg-password-toggle-icon", inputs: ["reg-password", "reg-confirm"] },
  { button: "btn-toggle-modal-password", icon: "modal-password-toggle-icon", inputs: ["modal-login-password"] },
  { button: "btn-toggle-modal-reg-password", icon: "modal-reg-password-toggle-icon", inputs: ["modal-reg-password", "modal-reg-confirm"] }
];

function resetAuthForms() {
  ["login-form", "register-form", "modal-login-form", "modal-register-form"].forEach(function (id) {
    const form = byId(id);
    if (!form) return;
    form.reset();
    clearFieldErrors(form);
  });
  setFormError("login-error", "");
  setFormError("register-error", "");
  setFormError("modal-login-error", "");
  setFormError("modal-register-error", "");
  PASSWORD_TOGGLES.forEach(function (t) {
    if (byId(t.button)) setPasswordVisible(t.button, t.icon, t.inputs, false);
  });
}

function showModalAuthMode(mode) {
  byId("modal-login-mode").hidden = mode !== "login";
  byId("modal-register-mode").hidden = mode !== "register";
  setText("login-modal-title", mode === "register" ? "Create your account" : "Log in to continue");
}

function openLoginModal() {
  resetAuthForms();
  showModalAuthMode("login");
  openDialog("login-modal");
  byId("modal-login-email").focus();
}

function finishSignIn(message) {
  resetAuthForms();
  closeDialog("login-modal");
  const user = getCurrentUser();
  const pending = pendingCartAction;
  pendingCartAction = null;
  showToast(message, "success");
  if (pending && user && !isWorkspaceRole(user.role)) {
    const added = addToCart(pending.productId, pending.quantity);
    if (pending.goToCheckout && added) {
      navigate("#/checkout");
    } else {
      const target = pending.returnHash || "#/home";
      if (window.location.hash === target) handleRoute();
      else navigate(target);
    }
    return;
  }
  navigate(getDefaultHash(user));
}

async function submitLoginForm(fields) {
  if (authInProgress) return;
  const form = byId(fields.formId);
  clearFieldErrors(form);
  setFormError(fields.errorId, "");

  const identifier = byId(fields.emailId).value.trim();
  const password = byId(fields.passwordId).value;
  if (!identifier) setFieldError(fields.emailId, "Enter your username or email.");
  if (!password) setFieldError(fields.passwordId, "Enter your password.");
  if (!identifier || !password) { focusFirstInvalid(form); return; }

  authInProgress = true;
  setBusy(byId(fields.buttonId), true);
  try {
    const result = await authenticate(identifier, password);
    if (!result.ok) { setFormError(fields.errorId, result.error); return; }
    if (!startSession(result.account)) {
      setFormError(fields.errorId, "Could not log you in. Your browser may be blocking site storage.");
      return;
    }
    finishSignIn("Welcome back, " + publicUser(result.account).name + "!");
  } catch (error) {
    console.error("Login failed", error);
    setFormError(fields.errorId, "Something went wrong. Please try again.");
  } finally {
    authInProgress = false;
    setBusy(byId(fields.buttonId), false);
  }
}

async function submitRegisterForm(fields) {
  if (authInProgress) return;
  const form = byId(fields.formId);
  clearFieldErrors(form);
  setFormError(fields.errorId, "");

  const username = byId(fields.usernameId).value.trim();
  const password = byId(fields.passwordId).value;
  const confirmation = byId(fields.confirmId).value;
  const errors = {};
  errors[fields.usernameId] = validateUsername(username) ||
    (isUsernameTaken(username) ? "That username is already taken. Please choose another one." : "");
  errors[fields.passwordId] = validatePassword(password);
  errors[fields.confirmId] = !confirmation ? "Type your password again." : (confirmation !== password ? "Passwords do not match." : "");
  Object.keys(errors).forEach(function (id) { setFieldError(id, errors[id]); });
  if (Object.keys(errors).some(function (id) { return errors[id]; })) { focusFirstInvalid(form); return; }

  authInProgress = true;
  setBusy(byId(fields.buttonId), true);
  try {
    const result = await createCustomerAccount(username, password);
    if (!result.ok) {
      if (result.field) setFieldError(fields.prefix + result.field, result.error);
      else setFormError(fields.errorId, result.error);
      focusFirstInvalid(form);
      return;
    }
    if (!startSession(result.account)) {
      closeDialog("login-modal");
      showToast("Account created. Please log in.", "success");
      navigate("#/login");
      return;
    }
    finishSignIn("Account created. Welcome to " + CONFIG.storeName + ", " + result.account.username + "!");
  } catch (error) {
    console.error("Sign-up failed", error);
    setFormError(fields.errorId, "Something went wrong. Please try again.");
  } finally {
    authInProgress = false;
    setBusy(byId(fields.buttonId), false);
  }
}

function handleLogin(event) {
  event.preventDefault();
  submitLoginForm({
    formId: "login-form",
    emailId: "login-email",
    passwordId: "login-password",
    errorId: "login-error",
    buttonId: "btn-login"
  });
}

function handleRegister(event) {
  event.preventDefault();
  submitRegisterForm({
    formId: "register-form",
    usernameId: "reg-username",
    passwordId: "reg-password",
    confirmId: "reg-confirm",
    prefix: "reg-",
    errorId: "register-error",
    buttonId: "btn-register"
  });
}

/* Clears what one person typed or filtered, so the next person does not see it. */
function clearPersonalState() {
  resetCatalogFilters();
  const checkout = byId("checkout-form");
  checkout.reset();
  clearFieldErrors(checkout);
}

function logout() {
  endSession();
  signedInStamp = "";
  pendingCartAction = null;
  closeAllDialogs();
  clearPersonalState();
  navigate("#/home");
  showToast("You have been logged out.", "info");
}

function initAuthForms() {
  byId("login-form").addEventListener("submit", handleLogin);
  byId("register-form").addEventListener("submit", handleRegister);
  byId("btn-show-register").addEventListener("click", function () {
    afterRender = function () { byId("reg-username").focus(); };
    navigate("#/register");
  });
  byId("btn-show-login").addEventListener("click", function () {
    afterRender = function () { byId("login-email").focus(); };
    navigate("#/login");
  });
  const guestBtn = byId("btn-continue-guest");
  if (guestBtn) {
    guestBtn.addEventListener("click", function () {
      pendingCartAction = null;
      resetAuthForms();
      navigate("#/home");
    });
  }
  byId("modal-login-form").addEventListener("submit", function (event) {
    event.preventDefault();
    submitLoginForm({
      formId: "modal-login-form",
      emailId: "modal-login-email",
      passwordId: "modal-login-password",
      errorId: "modal-login-error",
      buttonId: "btn-modal-login"
    });
  });
  byId("modal-register-form").addEventListener("submit", function (event) {
    event.preventDefault();
    submitRegisterForm({
      formId: "modal-register-form",
      usernameId: "modal-reg-username",
      passwordId: "modal-reg-password",
      confirmId: "modal-reg-confirm",
      prefix: "modal-reg-",
      errorId: "modal-register-error",
      buttonId: "btn-modal-register"
    });
  });
  byId("btn-modal-show-register").addEventListener("click", function () {
    showModalAuthMode("register");
    byId("modal-reg-username").focus();
  });
  byId("btn-modal-show-login").addEventListener("click", function () {
    showModalAuthMode("login");
    byId("modal-login-email").focus();
  });
  byId("login-modal").addEventListener("close", function () {
    if (!getCurrentUser()) pendingCartAction = null;
    resetAuthForms();
  });
  PASSWORD_TOGGLES.forEach(function (t) {
    byId(t.button).addEventListener("click", function () {
      setPasswordVisible(t.button, t.icon, t.inputs, byId(t.inputs[0]).type === "password");
    });
  });
}


/* ==========================================================================
   9. ROUTER AND NAVIGATION
   Customers use the store pages. Administrator, manager and staff accounts use
   the admin area. Every page change checks the permission again.
   ========================================================================== */
const ROUTES = Object.freeze({
  "login": { shell: "login", title: "Log in" },
  "register": { shell: "login", view: "login", title: "Create account" },
  "home": { shell: "customer", title: "Shop", allowGuest: true },
  "product": { shell: "customer", title: "Product", allowGuest: true },
  "cart": { shell: "customer", title: "Your cart" },
  "checkout": { shell: "customer", title: "Checkout" },
  "confirmation": { shell: "customer", title: "Order placed" },
  "orders": { shell: "customer", title: "My orders" },
  "account-settings": { shell: "customer", title: "Account settings" },
  "tracking": { shell: "customer", title: "Track order" },
  "admin-dashboard": { shell: "admin", title: "Dashboard", permission: "dashboard.view" },
  "admin-products": { shell: "admin", title: "Products", permission: "products.view" },
  "admin-orders": { shell: "admin", title: "Orders", permission: "orders.view" },
  "admin-accounts": { shell: "admin", title: "Accounts", permission: "accounts.view" }
});

let currentRoute = null;     // { name, param }
let signedInStamp = "";      // who was logged in at the last page change
let afterRender = null;      // one-time action to run after the next page change

function getDefaultHash(user) {
  if (!user) return "#/home";
  return isWorkspaceRole(user.role) ? "#/admin" : "#/home";
}

/* "#/product/p_1" -> { name: "product", param: "p_1" }, "#/admin/orders" -> "admin-orders" */
function parseRoute(hash) {
  const pieces = String(hash || "").replace(/^#\/?/, "").split("/");
  let name = pieces[0];
  let param = pieces[1] || "";
  if (name === "admin") {
    name = "admin-" + (pieces[1] || "dashboard");
    param = "";
  }
  if (!Object.prototype.hasOwnProperty.call(ROUTES, name)) return null;
  try { param = decodeURIComponent(param); } catch (error) { param = ""; }
  return { name: name, param: param };
}

/* Returns "" when the person may see the page, otherwise where to send them. */
function getRedirect(route, user) {
  if (!route) return getDefaultHash(user);
  const config = ROUTES[route.name];
  if (config.shell === "login") return user ? getDefaultHash(user) : "";
  if (!user) return config.allowGuest ? "" : "#/login";
  if (config.shell === "admin") return can(user, config.permission) ? "" : getDefaultHash(user);
  return isWorkspaceRole(user.role) ? "#/admin" : "";
}

function navigate(hash) {
  if (window.location.hash === hash) handleRoute();
  else window.location.hash = hash;
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme === "dark" ? "dark" : "light";
}

function getAdminTheme() {
  return loadJSON(STORAGE_KEYS.adminTheme, "dark") === "light" ? "light" : "dark";
}

function getUserStamp(user) {
  return user ? user.id + ":" + user.role : "";
}

/* Call before a shopping action. Opens the login popup if not signed in. */
function isShopperSignedIn(productId, quantity, goToCheckout) {
  const user = getCurrentUser();
  if (user && !isWorkspaceRole(user.role)) return true;
  if (!user) {
    if (productId) {
      pendingCartAction = {
        productId: productId,
        quantity: quantity || 1,
        goToCheckout: !!goToCheckout,
        returnHash: window.location.hash || "#/home"
      };
    }
    openLoginModal();
    return false;
  }
  handleRoute();
  return false;
}

function getInitials(name) {
  const words = String(name || "").split(/[\s._]+/).filter(Boolean);
  const text = words.length > 1 ? words[0].charAt(0) + words[1].charAt(0) : (words[0] || "NS").slice(0, 2);
  return text.toUpperCase();
}

function updateAdminChrome(route, user) {
  const roleLabel = getRoleLabel(user.role);
  setText("admin-role-label", roleLabel);
  updateAdminThemeToggle(user.theme);
  setText("admin-avatar", getInitials(user.name));
  byId("admin-avatar").title = user.name + " (" + roleLabel + ")";
  setText("admin-breadcrumb-current", ROUTES[route.name].title);
  document.querySelectorAll("[data-nav]").forEach(function (link) {
    link.hidden = !can(user, ROUTES[link.dataset.nav].permission);
    if (link.dataset.nav === route.name) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

function updateAdminThemeToggle(theme) {
  const isDark = theme === "dark";
  const button = byId("admin-theme-toggle");
  button.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
  button.setAttribute("title", isDark ? "Switch to light theme" : "Switch to dark theme");
  button.setAttribute("aria-pressed", String(isDark));
  byId("admin-theme-icon").setAttribute("href", isDark ? "#icon-sun" : "#icon-moon");
}

function renderAccountSettings() {
  const user = getCurrentUser();
  const account = user && user.role === ROLES.customer ? getAccountById(user.id) : null;
  if (!account) {
    navigate("#/home");
    return;
  }
  byId("account-full-name").value = account.fullName || "";
  byId("account-address").value = account.defaultAddress || "";
  byId("account-phone").value = account.phone || "";
  byId("account-email").value = account.email || "";
  byId("account-theme").value = account.theme === "dark" ? "dark" : "light";
  clearFieldErrors(byId("account-settings-form"));
  setFormError("account-settings-error", "");
}

function showView(route, user) {
  const config = ROUTES[route.name];
  const viewName = config.view || route.name;
  byId("customer-shell").hidden = config.shell !== "customer";
  byId("admin-shell").hidden = config.shell !== "admin";
  document.querySelectorAll("[data-view]").forEach(function (view) { view.hidden = view.dataset.view !== viewName; });
  document.body.dataset.route = viewName;
  document.title = config.title + " | " + CONFIG.storeName;
  if (config.shell === "login") showAuthMode(route.name);
  if (config.shell === "customer") {
    const headerUser = byId("header-user");
    const canOpenSettings = !!user && !isWorkspaceRole(user.role);
    setText("header-user", canOpenSettings ? user.name : "");
    headerUser.hidden = !canOpenSettings;
    if (canOpenSettings) headerUser.setAttribute("aria-label", "Account settings for " + user.name);
    else headerUser.removeAttribute("aria-label");
    byId("link-my-orders").hidden = !user;
    byId("btn-logout-customer").hidden = !user;
    const guestLoginBtn = byId("btn-guest-login");
    if (guestLoginBtn) guestLoginBtn.hidden = !!user;
    updateCartCount();
  }
  if (config.shell === "admin") updateAdminChrome(route, user);
}

function renderRoute(route, isRefresh) {
  switch (route.name) {
    case "home": renderHome(); break;
    case "product": renderProductPage(route.param, isRefresh); break;
    case "cart": renderCart(); break;
    case "checkout": renderCheckout(); break;
    case "confirmation": renderConfirmation(route.param); break;
    case "orders": renderMyOrders(); break;
    case "account-settings": renderAccountSettings(); break;
    case "tracking": renderTracking(route.param); break;
    case "admin-dashboard": renderAdminDashboard(); break;
    case "admin-products": renderAdminProducts(); break;
    case "admin-orders": renderAdminOrders(); break;
    case "admin-accounts": renderAdminAccounts(); break;
    default: break;   // login and register need no data
  }
}

function handleRoute() {
  const user = getCurrentUser();
  applyTheme(user ? user.theme : "light");
  const stamp = getUserStamp(user);
  if (stamp !== signedInStamp) {
    if (signedInStamp && !user) showToast("Please log in again to continue.", "info");
    signedInStamp = stamp;
    closeAllDialogs();
    clearPersonalState();
  }

  let route = parseRoute(window.location.hash);
  const redirect = getRedirect(route, user);
  if (redirect) {
    if (route && user && ROUTES[route.name].shell === "admin") showToast("You do not have access to that page.", "error");
    history.replaceState(null, "", redirect);
    route = parseRoute(redirect);
  }

  const pageChanged = !currentRoute || currentRoute.name !== route.name || currentRoute.param !== route.param;
  currentRoute = route;
  if (pageChanged) {
    closeAllDialogs();
    if (ROUTES[route.name].shell === "login") resetAuthForms();
  }
  setSiteMenu(false);
  setAdminMenu(false);
  showView(route, user);
  renderRoute(route, !pageChanged);
  if (pageChanged) window.scrollTo(0, 0);

  const action = afterRender;
  afterRender = null;
  if (action) action();
}

/* Redraws the open page after saved data changed. */
function refreshCurrentView() {
  if (!currentRoute || ROUTES[currentRoute.name].shell === "login") return;
  if (ROUTES[currentRoute.name].shell === "customer") updateCartCount();
  renderRoute(currentRoute, true);
}

/* Runs when another browser tab changes the store's data. */
function handleStorageChange(event) {
  if (event.key !== null && event.key.indexOf("neni.") !== 0) return;
  if (getUserStamp(getCurrentUser()) !== signedInStamp) handleRoute();
  else refreshCurrentView();
}

function goHomeThen(action) {
  if (currentRoute && currentRoute.name === "home") { action(); return; }
  afterRender = action;
  navigate("#/home");
}

function setSiteMenu(open) {
  byId("site-nav").classList.toggle("is-open", open);
  const toggle = byId("nav-toggle");
  toggle.setAttribute("aria-expanded", String(open));
  toggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
}

function setAdminMenu(open) {
  byId("admin-sidebar").classList.toggle("is-open", open);
  byId("admin-backdrop").hidden = !open;
  const toggle = byId("admin-nav-toggle");
  toggle.setAttribute("aria-expanded", String(open));
  toggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
}

function initNavigation() {
  byId("nav-toggle").addEventListener("click", function () {
    setSiteMenu(!byId("site-nav").classList.contains("is-open"));
  });
  byId("site-nav").addEventListener("click", function (event) {
    if (event.target.closest("a, button")) setSiteMenu(false);
  });
  byId("admin-nav-toggle").addEventListener("click", function () {
    setAdminMenu(!byId("admin-sidebar").classList.contains("is-open"));
  });
  byId("admin-backdrop").addEventListener("click", function () { setAdminMenu(false); });
  document.querySelectorAll(".admin-nav__link").forEach(function (link) {
    link.addEventListener("click", function () { setAdminMenu(false); });
  });
  document.addEventListener("click", function (event) {
    if (!event.target.closest("#site-nav, #nav-toggle")) setSiteMenu(false);
  });
  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") return;
    setSiteMenu(false);
    setAdminMenu(false);
  });
  byId("btn-logout-customer").addEventListener("click", logout);
  const guestLoginBtn = byId("btn-guest-login");
  if (guestLoginBtn) {
    guestLoginBtn.addEventListener("click", function () {
      pendingCartAction = null;
      navigate("#/login");
    });
  }
  byId("btn-logout-admin").addEventListener("click", logout);
  byId("admin-theme-toggle").addEventListener("click", function () {
    const theme = getAdminTheme() === "dark" ? "light" : "dark";
    if (!saveJSON(STORAGE_KEYS.adminTheme, theme)) {
      showToast("Could not save your theme preference.", "error");
      return;
    }
    applyTheme(theme);
    updateAdminThemeToggle(theme);
  });
  byId("btn-explore-categories").addEventListener("click", function () { goHomeThen(showCategories); });
}

function initAccountSettings() {
  byId("account-settings-form").addEventListener("submit", function (event) {
    event.preventDefault();
    const form = event.currentTarget;
    clearFieldErrors(form);
    setFormError("account-settings-error", "");
    const user = getCurrentUser();
    if (!user || user.role !== ROLES.customer) {
      setFormError("account-settings-error", "Please sign in with a customer account to update these settings.");
      return;
    }

    const result = updateCustomerSettings(user.id, {
      fullName: byId("account-full-name").value,
      defaultAddress: byId("account-address").value,
      phone: byId("account-phone").value,
      email: byId("account-email").value,
      theme: byId("account-theme").value
    });
    if (!result.ok) {
      if (result.field) {
        setFieldError(result.field, result.error);
        byId(result.field).focus();
      } else {
        setFormError("account-settings-error", result.error);
      }
      return;
    }

    applyTheme(result.account.theme);
    setText("header-user", result.account.fullName || result.account.username);
    byId("header-user").setAttribute("aria-label", "Account settings for " + (result.account.fullName || result.account.username));
    renderAccountSettings();
    showToast("Your account settings have been saved.", "success");
  });

  byId("btn-delete-own-account").addEventListener("click", async function () {
    const user = getCurrentUser();
    if (!user || user.role !== ROLES.customer) {
      showToast("Please sign in with a customer account to delete it.", "error");
      return;
    }
    const confirmed = await confirmAction({
      title: "Delete your account?",
      message: "Your account and saved profile will be deleted. Past order records will remain with the store, but you will no longer be able to access them.",
      confirmLabel: "Delete account",
      danger: true
    });
    if (!confirmed) return;

    const result = deleteOwnCustomerAccount(user.id);
    if (!result.ok) {
      showToast(result.error, "error");
      return;
    }
    endSession();
    signedInStamp = "";
    pendingCartAction = null;
    clearPersonalState();
    applyTheme("light");
    navigate("#/home");
    showToast(
      result.cleanupFailed ? "Your account was deleted, but its saved cart could not be cleared." : "Your account has been deleted.",
      result.cleanupFailed ? "error" : "success"
    );
  });
}

function startRouter() {
  window.addEventListener("hashchange", handleRoute);
  window.addEventListener("storage", handleStorageChange);
  handleRoute();
}


/* ==========================================================================
   10. CATALOG (home page): categories, subcategories, search and product cards
   ========================================================================== */
const catalogFilters = { query: "", categoryId: "", subcategoryId: "" };

function isProductRecord(product) {
  return !!product && typeof product === "object" && typeof product.id === "string";
}

function getProductLink(productId) {
  return "#/product/" + encodeURIComponent(productId);
}

/* "Foods · Canned Goods", or only the category when there is no subcategory. */
function getCategoryLabel(product) {
  const category = getCategoryName(product.categoryId);
  return subcategoryBelongsTo(product.subcategoryId, product.categoryId)
    ? category + " · " + getSubcategoryName(product.subcategoryId)
    : category;
}

function toSearchText(value) {
  return normalizeSearch(value).replace(/\s*&\s*/g, " and ");
}

/* Every typed word must appear in the name, SKU, description, category or subcategory. */
function matchesProductSearch(product, query) {
  const words = toSearchText(query).split(" ").filter(Boolean);
  if (!words.length) return true;
  const text = toSearchText([
    product.name, product.sku, product.description,
    getCategoryName(product.categoryId), getSubcategoryName(product.subcategoryId)
  ].join(" "));
  return words.every(function (word) { return text.indexOf(word) !== -1; });
}

function renderTabs(container, className, items, activeValue) {
  const scrollLeft = container.scrollLeft;
  const hadFocus = container.contains(document.activeElement);
  container.replaceChildren(...items.map(function (item) {
    const active = item.value === activeValue;
    const button = createElement("button", className + (active ? " is-active" : ""), item.label);
    button.type = "button";
    button.dataset.value = item.value;
    button.setAttribute("aria-pressed", String(active));
    return button;
  }));
  container.scrollLeft = scrollLeft;
  const current = container.querySelector(".is-active");
  if (hadFocus && current) current.focus({ preventScroll: true });
}

function renderCategoryTabs(categories) {
  const items = [{ value: "", label: "All" }].concat(categories.map(function (c) { return { value: c.id, label: c.name }; }));
  renderTabs(byId("category-tabs"), "category-tab", items, catalogFilters.categoryId);
}

/* Shows only the subcategories that have products in the chosen category. */
function renderSubcategoryTabs(products) {
  const container = byId("subcategory-tabs");
  const categoryId = catalogFilters.categoryId;
  const used = new Set(products
    .filter(function (p) { return p.categoryId === categoryId; })
    .map(function (p) { return p.subcategoryId; }));
  const list = categoryId ? getSubcategories(categoryId).filter(function (s) {
    return used.has(s.id) || s.id === catalogFilters.subcategoryId;
  }) : [];
  container.hidden = list.length === 0;
  const items = [{ value: "", label: "All " + getCategoryName(categoryId) }]
    .concat(list.map(function (s) { return { value: s.id, label: s.name }; }));
  renderTabs(container, "subcategory-tab", list.length ? items : [], catalogFilters.subcategoryId);
}

/* Fills a .badge with "Low stock" or "Out of stock", and hides it otherwise. */
function setStockBadge(badge, state) {
  badge.hidden = state === "in";
  badge.dataset.state = state;
  badge.textContent = state === "out" ? "Out of stock" : (state === "low" ? "Low stock" : "");
}

function createProductCard(product) {
  const card = cloneTemplate("tpl-product-card");
  const state = getStockState(product);
  card.dataset.productId = product.id;
  card.classList.toggle("is-out", state === "out");

  const media = getPart(card, "media-link");
  media.href = getProductLink(product.id);
  media.tabIndex = -1;                       // the product name is the keyboard link
  media.setAttribute("aria-hidden", "true");
  setImage(getPart(card, "image"), product.imageId, product.name, product.sku, product.image);
  setStockBadge(getPart(card, "badge"), state);

  getPart(card, "category").textContent = getCategoryLabel(product);
  const name = getPart(card, "name");
  name.textContent = product.name;
  name.href = getProductLink(product.id);
  getPart(card, "price").textContent = formatPeso(product.price);

  const stock = getPart(card, "stock");
  stock.textContent = getStockLabel(product);
  stock.dataset.state = state;

  const add = getPart(card, "add");
  add.disabled = state === "out";
  add.textContent = state === "out" ? "Out of stock" : "Add to Cart";
  if (state !== "out") add.setAttribute("aria-label", "Add " + product.name + " to cart");
  return card;
}

function renderCatalog(products) {
  const visible = products.filter(function (p) {
    if (catalogFilters.categoryId && p.categoryId !== catalogFilters.categoryId) return false;
    if (catalogFilters.subcategoryId && p.subcategoryId !== catalogFilters.subcategoryId) return false;
    return matchesProductSearch(p, catalogFilters.query);
  });

  let title = "All products";
  if (catalogFilters.subcategoryId) title = getSubcategoryName(catalogFilters.subcategoryId);
  else if (catalogFilters.categoryId) title = getCategoryName(catalogFilters.categoryId);
  else if (catalogFilters.query.trim()) title = "Search results";

  setText("catalog-title", title);
  setText("catalog-count", pluralize(visible.length, "product"));
  byId("product-grid").replaceChildren(...visible.map(createProductCard));
  byId("product-grid").hidden = visible.length === 0;
  byId("catalog-empty").hidden = visible.length !== 0;
}

function renderHome() {
  const products = getProducts().filter(isProductRecord);
  const categories = getCategories();
  if (catalogFilters.categoryId && !categories.some(function (c) { return c.id === catalogFilters.categoryId; })) {
    catalogFilters.categoryId = "";
  }
  if (!subcategoryBelongsTo(catalogFilters.subcategoryId, catalogFilters.categoryId)) catalogFilters.subcategoryId = "";
  const search = byId("header-search");
  if (search.value !== catalogFilters.query) search.value = catalogFilters.query;
  renderCategoryTabs(categories);
  renderSubcategoryTabs(products);
  renderCatalog(products);
}

function resetCatalogFilters() {
  catalogFilters.query = "";
  catalogFilters.categoryId = "";
  catalogFilters.subcategoryId = "";
  byId("header-search").value = "";
}

function showCatalog() {
  scrollToElement(byId("catalog"));
}

function showCategories() {
  showCatalog();
  const tab = byId("category-tabs").querySelector(".is-active");
  if (tab) tab.focus({ preventScroll: true });
}

function initCatalog() {
  byId("category-tabs").addEventListener("click", function (event) {
    const tab = event.target.closest(".category-tab");
    if (!tab) return;
    catalogFilters.categoryId = tab.dataset.value;
    catalogFilters.subcategoryId = "";
    renderHome();
    showCatalog();
  });
  byId("subcategory-tabs").addEventListener("click", function (event) {
    const tab = event.target.closest(".subcategory-tab");
    if (!tab) return;
    catalogFilters.subcategoryId = tab.dataset.value;
    renderHome();
    showCatalog();
  });
  byId("header-search").addEventListener("input", function (event) {
    catalogFilters.query = event.target.value;
    if (currentRoute && currentRoute.name === "home") renderHome();
    else navigate("#/home");
  });
  byId("header-search-form").addEventListener("submit", function (event) {
    event.preventDefault();
    goHomeThen(showCatalog);
  });
  byId("btn-clear-filters").addEventListener("click", function () {
    resetCatalogFilters();
    renderHome();
    byId("header-search").focus();
  });
  byId("product-grid").addEventListener("click", function (event) {
    const button = event.target.closest('[data-role="add"]');
    if (!button) return;
    const productId = button.closest("[data-product-id]").dataset.productId;
    if (isShopperSignedIn(productId, 1, false)) addToCart(productId, 1);
  });
}


/* ==========================================================================
   11. PRODUCT DETAILS
   ========================================================================== */
/* Keeps the quantity between 1 and the available stock. Returns the quantity. */
function setDetailQuantity(value) {
  const product = currentRoute ? getProductById(currentRoute.param) : null;
  const max = getMaxOrderQty(product);
  let quantity = Math.floor(Number(value));
  if (!Number.isFinite(quantity) || quantity < 1) quantity = 1;
  const limited = max > 0 && quantity > max;
  if (limited) quantity = max;

  const input = byId("pd-qty");
  input.value = String(quantity);
  input.max = String(Math.max(max, 1));
  input.disabled = max === 0;
  byId("pd-qty-minus").disabled = max === 0 || quantity <= 1;
  byId("pd-qty-plus").disabled = max === 0 || quantity >= max;

  const inCart = product ? getCartQuantity(product.id) : 0;
  let hint = "";
  if (max === 0) hint = "This item is currently out of stock.";
  else if (limited) hint = "Only " + max + " available.";
  else if (inCart > 0) hint = "You already have " + inCart + " in your cart.";
  setText("pd-qty-hint", hint);
  return quantity;
}

function renderProductPage(productId, isRefresh) {
  const product = getProductById(productId);
  byId("product-detail").hidden = !product;
  byId("product-not-found").hidden = !!product;
  setText("pd-breadcrumb-name", product ? product.name : "Not found");
  if (!product) return;

  const state = getStockState(product);
  document.title = product.name + " | " + CONFIG.storeName;
  setImage(byId("pd-image"), product.imageId, product.name, product.sku, product.image);
  setStockBadge(byId("pd-badge"), state);
  setText("pd-category", getCategoryLabel(product));
  setText("pd-name", product.name);
  setText("pd-sku", product.sku ? "SKU: " + product.sku : "");
  byId("pd-sku").hidden = !product.sku;
  setText("pd-stock", getStockLabel(product));
  byId("pd-stock").dataset.state = state;
  setText("pd-price", formatPeso(product.price));
  setText("pd-description", product.description || "");
  byId("pd-description").hidden = !product.description;

  byId("pd-add-to-cart").disabled = state === "out";
  byId("pd-buy-now").disabled = state === "out";
  setDetailQuantity(isRefresh ? byId("pd-qty").value : 1);
}

function purchaseFromDetail(goToCheckout) {
  const quantity = setDetailQuantity(byId("pd-qty").value);
  if (!isShopperSignedIn(currentRoute.param, quantity, goToCheckout)) return;
  const added = addToCart(currentRoute.param, quantity);
  if (added && goToCheckout) navigate("#/checkout");
  else renderProductPage(currentRoute.param, true);
}

function initProductPage() {
  byId("pd-qty-minus").addEventListener("click", function () { setDetailQuantity(Number(byId("pd-qty").value) - 1); });
  byId("pd-qty-plus").addEventListener("click", function () { setDetailQuantity(Number(byId("pd-qty").value) + 1); });
  byId("pd-qty").addEventListener("change", function (event) { setDetailQuantity(event.target.value); });
  byId("pd-add-to-cart").addEventListener("click", function () { purchaseFromDetail(false); });
  byId("pd-buy-now").addEventListener("click", function () { purchaseFromDetail(true); });
}


/* ==========================================================================
   12. SETUP FOR THIS PART (called by the startup code in Part 4)
   ========================================================================== */
function initInterface() {
  initDialogs();
  initNavigation();
  initAccountSettings();
  initAuthForms();
  initCatalog();
  initProductPage();
}

/* ======================= END OF PART 2 OF 4 ======================= */

/* ==========================================================================
   PART 3 OF 4   Shopping cart, checkout, orders, tracking, admin dashboard and orders
   ========================================================================== */


/* ==========================================================================
   13. SHOPPING CART
   Carts are stored in localStorage under STORAGE_KEYS.carts as { [userId]: [{ productId, quantity }] }.
   ========================================================================== */
function loadCartMap() {
  const map = loadJSON(STORAGE_KEYS.carts, {});
  return map && typeof map === "object" && !Array.isArray(map) ? map : {};
}

function getUserCart(userId) {
  if (!userId) return [];
  const raw = loadCartMap()[userId];
  if (!Array.isArray(raw)) return [];
  return raw.filter(function (entry) {
    return entry && typeof entry.productId === "string" && Number(entry.quantity) > 0;
  }).map(function (entry) {
    return { productId: entry.productId, quantity: Math.floor(Number(entry.quantity)) };
  });
}

function saveUserCart(userId, items) {
  if (!userId) return false;
  const map = loadCartMap();
  if (items.length) map[userId] = items;
  else delete map[userId];
  return saveJSON(STORAGE_KEYS.carts, map);
}

function getCartQuantity(productId) {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return 0;
  const item = getUserCart(user.id).find(function (entry) { return entry.productId === productId; });
  return item ? item.quantity : 0;
}

function getCartItemCount(userId) {
  return getUserCart(userId).reduce(function (sum, entry) {
    const product = getProductById(entry.productId);
    return product ? sum + entry.quantity : sum;
  }, 0);
}

function updateCartCount(bump) {
  const badge = byId("cart-count");
  if (!badge) return;
  const user = getCurrentUser();
  const count = (user && !isWorkspaceRole(user.role)) ? getCartItemCount(user.id) : 0;
  badge.textContent = String(count);
  badge.classList.toggle("is-empty", count === 0);
  if (bump && count > 0) {
    badge.classList.remove("is-bump");
    void badge.offsetWidth;
    badge.classList.add("is-bump");
  }
}

/* Reconciles a customer's cart against live product records.
   Returns { entries: [{ product, quantity, warning, available }], notices: string[], changed: boolean, hasIssues: boolean }. */
function reconcileUserCart(userId) {
  const raw = getUserCart(userId);
  const nextRaw = [];
  const entries = [];
  const notices = [];
  let changed = false;
  let removedMissing = false;
  let adjustedStock = false;
  let hasUnavailable = false;

  raw.forEach(function (item) {
    const product = getProductById(item.productId);
    if (!product) {
      changed = true;
      removedMissing = true;
      return;
    }
    const max = getMaxOrderQty(product);
    if (max === 0) {
      hasUnavailable = true;
      nextRaw.push({ productId: product.id, quantity: item.quantity });
      entries.push({
        product: product,
        quantity: item.quantity,
        available: false,
        warning: "Out of stock — remove this item to proceed to checkout."
      });
      return;
    }
    let qty = item.quantity;
    let warning = "";
    if (qty > max) {
      qty = max;
      changed = true;
      adjustedStock = true;
      warning = "Quantity adjusted to " + max + " based on available stock.";
    } else if (getStockState(product) === "low") {
      warning = "Only " + max + " left in stock.";
    }
    nextRaw.push({ productId: product.id, quantity: qty });
    entries.push({ product: product, quantity: qty, available: true, warning: warning });
  });

  if (changed) saveUserCart(userId, nextRaw);
  if (removedMissing) notices.push("One or more items were removed because they are no longer in the store.");
  if (adjustedStock) notices.push("Some item quantities were updated to match current stock.");
  if (hasUnavailable) notices.push("Some items in your cart are currently out of stock. Remove them before checking out.");

  return { entries: entries, notices: notices, changed: changed, hasIssues: hasUnavailable };
}

function addToCart(productId, quantity) {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return false;
  const product = getProductById(productId);
  if (!isPurchasable(product)) {
    showToast("This product is currently out of stock.", "error");
    return false;
  }

  const max = getMaxOrderQty(product);
  const addQty = Math.max(1, Math.floor(Number(quantity) || 1));
  const cart = getUserCart(user.id);
  const index = cart.findIndex(function (entry) { return entry.productId === productId; });
  const currentQty = index === -1 ? 0 : cart[index].quantity;

  if (currentQty >= max) {
    showToast("You already have the maximum available stock (" + max + ") in your cart.", "info");
    return false;
  }

  const nextQty = Math.min(currentQty + addQty, max);
  if (index === -1) cart.push({ productId: productId, quantity: nextQty });
  else cart[index] = { productId: productId, quantity: nextQty };

  if (!saveUserCart(user.id, cart)) {
    showToast("Could not update your cart. Your browser may be blocking site storage.", "error");
    return false;
  }

  updateCartCount(true);
  if (currentQty + addQty > max) {
    showToast(product.name + " added to cart (limited to " + max + " available).", "info");
  } else {
    showToast(product.name + " added to cart.", "success");
  }
  return true;
}

function setCartItemQuantity(productId, requestedQty) {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return;
  const cart = getUserCart(user.id);
  const index = cart.findIndex(function (entry) { return entry.productId === productId; });
  if (index === -1) return;

  const product = getProductById(productId);
  if (!product) {
    cart.splice(index, 1);
    saveUserCart(user.id, cart);
    updateCartCount(false);
    renderCart();
    return;
  }

  const max = getMaxOrderQty(product);
  if (max === 0) {
    showToast("This product is out of stock. Remove it from your cart.", "error");
    renderCart();
    return;
  }

  let qty = Math.floor(Number(requestedQty));
  if (!Number.isFinite(qty) || qty < 1) qty = 1;
  if (qty > max) {
    qty = max;
    showToast("Only " + max + " available for " + product.name + ".", "info");
  }
  cart[index] = { productId: productId, quantity: qty };
  if (!saveUserCart(user.id, cart)) {
    showToast("Could not save cart changes.", "error");
    return;
  }
  updateCartCount(false);
  renderCart();
}

function removeFromCart(productId) {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return;
  const cart = getUserCart(user.id).filter(function (entry) { return entry.productId !== productId; });
  if (!saveUserCart(user.id, cart)) {
    showToast("Could not update your cart.", "error");
    return;
  }
  updateCartCount(false);
  renderCart();
  showToast("Item removed from cart.", "info");
}

function createCartItemElement(entry) {
  const product = entry.product;
  const item = cloneTemplate("tpl-cart-item");
  item.dataset.productId = product.id;

  const linkHref = getProductLink(product.id);
  const mediaLink = getPart(item, "media-link");
  mediaLink.href = linkHref;
  mediaLink.tabIndex = -1;
  mediaLink.setAttribute("aria-hidden", "true");
  setImage(getPart(item, "image"), product.imageId, product.name, product.sku, product.image);

  const nameLink = getPart(item, "name");
  nameLink.textContent = product.name;
  nameLink.href = linkHref;

  getPart(item, "unit-price").textContent = formatPeso(product.price) + " each";

  const warningEl = getPart(item, "warning");
  warningEl.textContent = entry.warning || "";
  warningEl.hidden = !entry.warning;

  const max = getMaxOrderQty(product);
  const qtyInput = getPart(item, "qty");
  const minusBtn = getPart(item, "minus");
  const plusBtn = getPart(item, "plus");
  qtyInput.value = String(entry.quantity);
  qtyInput.max = String(Math.max(max, 1));
  qtyInput.disabled = !entry.available;
  minusBtn.disabled = !entry.available || entry.quantity <= 1;
  plusBtn.disabled = !entry.available || entry.quantity >= max;

  const lineTotal = roundMoney(Number(product.price) * entry.quantity);
  getPart(item, "subtotal").textContent = formatPeso(lineTotal);
  getPart(item, "remove").setAttribute("aria-label", "Remove " + product.name + " from cart");
  return item;
}

function renderCart() {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return;

  const state = reconcileUserCart(user.id);
  if (state.changed) updateCartCount(false);

  const empty = state.entries.length === 0;
  byId("cart-layout").hidden = empty;
  byId("cart-empty").hidden = !empty;

  const totalQty = state.entries.reduce(function (sum, e) { return sum + e.quantity; }, 0);
  const subtotal = state.entries.reduce(function (sum, e) {
    return e.available ? roundMoney(sum + roundMoney(Number(e.product.price) * e.quantity)) : sum;
  }, 0);

  setText("cart-heading-text", empty ? "Your cart is currently empty." : pluralize(totalQty, "item") + " in your cart");
  byId("cart-list").replaceChildren(...state.entries.map(createCartItemElement));

  const noticeNodes = state.notices.map(function (msg) {
    return createNotice("warning", msg);
  });
  byId("cart-notices").replaceChildren(...noticeNodes);

  setText("cart-total-qty", String(totalQty));
  setText("cart-subtotal", formatPeso(subtotal));
  setText("cart-total", formatPeso(subtotal));

  const proceedBtn = byId("btn-proceed-checkout");
  const purchasableCount = state.entries.filter(function (e) { return e.available; }).length;
  proceedBtn.disabled = empty || state.hasIssues || purchasableCount === 0;
}

function initCart() {
  const list = byId("cart-list");
  list.addEventListener("click", function (event) {
    const row = event.target.closest("[data-product-id]");
    if (!row || !isShopperSignedIn()) return;
    const productId = row.dataset.productId;
    if (event.target.closest('[data-role="remove"]')) {
      removeFromCart(productId);
      return;
    }
    if (event.target.closest('[data-role="minus"]')) {
      const input = getPart(row, "qty");
      setCartItemQuantity(productId, Number(input.value) - 1);
      return;
    }
    if (event.target.closest('[data-role="plus"]')) {
      const input = getPart(row, "qty");
      setCartItemQuantity(productId, Number(input.value) + 1);
    }
  });

  list.addEventListener("change", function (event) {
    const input = event.target.closest('[data-role="qty"]');
    if (!input || !isShopperSignedIn()) return;
    const row = input.closest("[data-product-id]");
    if (row) setCartItemQuantity(row.dataset.productId, input.value);
  });

  byId("btn-proceed-checkout").addEventListener("click", function () {
    if (!isShopperSignedIn()) return;
    const user = getCurrentUser();
    const state = reconcileUserCart(user.id);
    if (!state.entries.length || state.hasIssues) {
      renderCart();
      showToast("Please review your cart items before checking out.", "error");
      return;
    }
    navigate("#/checkout");
  });
}


/* ==========================================================================
   14. CHECKOUT AND ORDER PLACEMENT
   ========================================================================== */
function getSelectedPaymentMethod() {
  const checked = document.querySelector('#checkout-form input[name="payment"]:checked');
  return checked && PAYMENT_METHODS[checked.value] ? checked.value : "cod";
}

function syncCheckoutPaymentUI() {
  const method = getSelectedPaymentMethod();
  const isDelivery = method === "cod";
  byId("co-address-req").hidden = !isDelivery;
  setText("co-address-hint", isDelivery ? "Required for Cash on Delivery." : "Optional for store pickup.");
  byId("pickup-note").hidden = isDelivery;
  if (!isDelivery) setFieldError("co-address", "");
}

function createSummaryItemElement(itemData) {
  const row = cloneTemplate("tpl-summary-item");
  setImage(getPart(row, "image"), itemData.imageId, itemData.name, itemData.sku, itemData.image);
  getPart(row, "name").textContent = itemData.name;
  getPart(row, "unit-price").textContent = formatPeso(itemData.unitPrice) + " each";
  getPart(row, "qty").textContent = "\u00d7" + itemData.quantity;
  getPart(row, "subtotal").textContent = formatPeso(itemData.subtotal);
  return row;
}

function renderCheckout() {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return;

  const account = getAccountById(user.id);
  if (account) {
    if (!byId("co-name").value) byId("co-name").value = account.fullName || "";
    if (!byId("co-phone").value) byId("co-phone").value = account.phone || "";
    if (!byId("co-email").value) byId("co-email").value = account.email || "";
    if (!byId("co-address").value) byId("co-address").value = account.defaultAddress || "";
  }

  const state = reconcileUserCart(user.id);
  if (state.changed) updateCartCount(false);
  if (!state.entries.length || state.hasIssues) {
    if (state.hasIssues) showToast("Please remove out-of-stock items from your cart first.", "error");
    navigate("#/cart");
    return;
  }

  syncCheckoutPaymentUI();

  const method = getSelectedPaymentMethod();
  const methodInfo = PAYMENT_METHODS[method];
  let totalQty = 0;
  let subtotal = 0;
  const lineItems = state.entries.map(function (entry) {
    const unitPrice = roundMoney(Number(entry.product.price));
    const lineSubtotal = roundMoney(unitPrice * entry.quantity);
    totalQty += entry.quantity;
    subtotal = roundMoney(subtotal + lineSubtotal);
    return {
      productId: entry.product.id,
      sku: entry.product.sku || "",
      name: entry.product.name,
      imageId: entry.product.imageId || null,
      unitPrice: unitPrice,
      quantity: entry.quantity,
      subtotal: lineSubtotal
    };
  });

  const deliveryFee = methodInfo.deliveryFee;
  const total = roundMoney(subtotal + deliveryFee);

  setText("checkout-item-count", pluralize(totalQty, "item"));
  byId("checkout-items").replaceChildren(...lineItems.map(createSummaryItemElement));
  byId("checkout-notices").replaceChildren(...state.notices.map(function (msg) { return createNotice("warning", msg); }));
  setText("checkout-subtotal", formatPeso(subtotal));
  setText("checkout-delivery-fee", deliveryFee > 0 ? formatPeso(deliveryFee) : "Free");
  setText("checkout-total", formatPeso(total));
  setFormError("checkout-error", "");
}

function validateCheckoutFields(values, method) {
  const errors = {};
  if (!values.name) errors["co-name"] = "Enter your full name.";

  const phoneDigits = values.phone.replace(/\D/g, "");
  if (!values.phone) errors["co-phone"] = "Enter your contact number.";
  else if (phoneDigits.length < 7 || !/^[0-9+\-()\s.]+$/.test(values.phone)) {
    errors["co-phone"] = "Enter a valid contact number.";
  }

  if (!values.email) errors["co-email"] = "Enter your email address.";
  else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(values.email)) {
    errors["co-email"] = "Enter a valid email address.";
  }

  if (method === "cod" && !values.address) {
    errors["co-address"] = "Enter your delivery address.";
  }

  if (!PAYMENT_METHODS[method]) {
    errors.payment = "Choose a payment method.";
  }
  return errors;
}

function generateOrderId() {
  const stamp = Date.now().toString(36).toUpperCase();
  const rand = Math.random().toString(36).slice(2, 5).toUpperCase();
  return "ORD-" + stamp + "-" + rand;
}

function handleCheckoutSubmit(event) {
  event.preventDefault();
  if (!isShopperSignedIn()) return;
  const user = getCurrentUser();
  const form = byId("checkout-form");
  clearFieldErrors(form);
  setFormError("checkout-error", "");

  const method = getSelectedPaymentMethod();
  const values = {
    name: cleanText(byId("co-name").value, 80),
    phone: cleanText(byId("co-phone").value, 20),
    email: cleanText(byId("co-email").value, 120),
    address: cleanText(byId("co-address").value, 250),
    notes: cleanText(byId("co-notes").value, 250)
  };

  const errors = validateCheckoutFields(values, method);
  Object.keys(errors).forEach(function (id) { setFieldError(id, errors[id]); });
  if (Object.keys(errors).length) {
    focusFirstInvalid(form);
    return;
  }

  const placeBtn = byId("btn-place-order");
  setBusy(placeBtn, true);
  try {
    const state = reconcileUserCart(user.id);
    if (!state.entries.length) {
      showToast("Your cart is empty.", "error");
      navigate("#/cart");
      return;
    }
    if (state.changed || state.hasIssues) {
      updateCartCount(false);
      if (state.hasIssues) {
        showToast("Some items in your cart went out of stock.", "error");
        navigate("#/cart");
      } else {
        renderCheckout();
        setFormError("checkout-error", "Stock changed while you were checking out. Please review the updated summary and submit again.");
      }
      return;
    }

    const products = getProducts();
    const previousProducts = products.slice();
    const methodInfo = PAYMENT_METHODS[method];
    let subtotal = 0;
    const orderItems = [];

    for (let i = 0; i < state.entries.length; i++) {
      const entry = state.entries[i];
      const pIndex = products.findIndex(function (p) { return p.id === entry.product.id; });
      const live = pIndex === -1 ? null : products[pIndex];
      if (!live || getMaxOrderQty(live) < entry.quantity) {
        reconcileUserCart(user.id);
        updateCartCount(false);
        renderCheckout();
        setFormError("checkout-error", "Available stock changed just now. Please review your order summary.");
        return;
      }
      const newStock = Math.max(0, Math.floor(Number(live.stock)) - entry.quantity);
      products[pIndex] = Object.assign({}, live, {
        stock: newStock,
        availability: newStock > 0 ? live.availability : "out_of_stock",
        updatedAt: new Date().toISOString()
      });

      const unitPrice = roundMoney(Number(live.price));
      const lineSubtotal = roundMoney(unitPrice * entry.quantity);
      subtotal = roundMoney(subtotal + lineSubtotal);
      orderItems.push({
        productId: live.id,
        sku: live.sku || "",
        name: live.name,
        imageId: live.imageId || null,
        unitPrice: unitPrice,
        quantity: entry.quantity,
        subtotal: lineSubtotal
      });
    }

    const now = new Date().toISOString();
    const deliveryFee = methodInfo.deliveryFee;
    const order = {
      id: generateOrderId(),
      userId: user.id,
      createdAt: now,
      updatedAt: now,
      status: "pending",
      customer: {
        name: values.name,
        email: values.email,
        phone: values.phone,
        address: methodInfo.fulfillment === "delivery" ? values.address : "",
        notes: values.notes
      },
      paymentMethod: method,
      fulfillment: methodInfo.fulfillment,
      subtotal: subtotal,
      deliveryFee: deliveryFee,
      total: roundMoney(subtotal + deliveryFee),
      items: orderItems,
      history: [{ status: "pending", at: now }]
    };

    const orders = getOrders();
    orders.push(order);

    if (!saveProducts(products)) {
      setFormError("checkout-error", "Could not reserve product stock. Please try again.");
      return;
    }
    if (!saveOrders(orders)) {
      saveProducts(previousProducts);
      setFormError("checkout-error", "Could not save your order. Your browser may be blocking site storage.");
      return;
    }

    saveUserCart(user.id, []);
    updateCartCount(false);
    form.reset();
    clearFieldErrors(form);
    showToast("Order " + order.id + " placed!", "success");
    navigate("#/confirmation/" + encodeURIComponent(order.id));
  } finally {
    setBusy(placeBtn, false);
  }
}

function initCheckout() {
  const form = byId("checkout-form");
  form.addEventListener("submit", handleCheckoutSubmit);
  form.addEventListener("change", function (event) {
    if (event.target.name === "payment") renderCheckout();
  });
}


/* ==========================================================================
   15. ORDERS, CONFIRMATION AND TRACKING
   ========================================================================== */
function isOrderRecord(order) {
  return !!order && typeof order === "object" && typeof order.id === "string";
}

function getOrders() {
  return loadList(STORAGE_KEYS.orders).filter(isOrderRecord);
}

function saveOrders(list) {
  return saveJSON(STORAGE_KEYS.orders, list);
}

function getOrderById(orderId) {
  return getOrders().find(function (o) { return o.id === orderId; }) || null;
}

function sortOrdersNewestFirst(list) {
  return list.slice().sort(function (a, b) {
    return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
  });
}

function getOrderItemCount(order) {
  if (!Array.isArray(order.items)) return 0;
  return order.items.reduce(function (sum, item) { return sum + (Number(item.quantity) || 0); }, 0);
}

function renderConfirmation(orderId) {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return;
  const order = getOrderById(orderId);
  if (!order || order.userId !== user.id) {
    navigate("#/orders");
    return;
  }
  setText("conf-order-id", order.id);
  setText("conf-total", formatPeso(order.total));
  setText("conf-payment", getPaymentLabel(order.paymentMethod));
  setStatusBadge(byId("conf-status"), order.status, order.fulfillment);
  byId("conf-track").href = "#/tracking/" + encodeURIComponent(order.id);
}

function createOrderCardElement(order) {
  const card = cloneTemplate("tpl-order-card");
  card.dataset.orderId = order.id;
  getPart(card, "id").textContent = order.id;
  getPart(card, "date").textContent = formatDateTime(order.createdAt);
  setStatusBadge(getPart(card, "status"), order.status, order.fulfillment);

  const items = Array.isArray(order.items) ? order.items : [];
  const summary = items.slice(0, 3).map(function (item) {
    return item.name + " \u00d7 " + item.quantity;
  }).join(", ") + (items.length > 3 ? " and " + (items.length - 3) + " more" : "");
  getPart(card, "items").textContent = summary || pluralize(getOrderItemCount(order), "item");
  getPart(card, "total").textContent = formatPeso(order.total);
  getPart(card, "track").href = "#/tracking/" + encodeURIComponent(order.id);
  return card;
}

function renderMyOrders() {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return;
  const mine = sortOrdersNewestFirst(getOrders().filter(function (o) { return o.userId === user.id; }));
  const list = byId("orders-list");
  list.replaceChildren(...mine.map(createOrderCardElement));
  list.hidden = mine.length === 0;
  byId("orders-empty").hidden = mine.length !== 0;
}

function getStatusTimestamp(order, status) {
  if (!Array.isArray(order.history)) return "";
  for (let i = order.history.length - 1; i >= 0; i--) {
    if (order.history[i] && order.history[i].status === status && order.history[i].at) {
      return formatDateTime(order.history[i].at);
    }
  }
  return "";
}

function buildTimelineStep(state, title, desc, time) {
  const step = cloneTemplate("tpl-timeline-step");
  step.dataset.state = state;
  getPart(step, "title").textContent = title;
  getPart(step, "desc").textContent = desc;
  const timeEl = getPart(step, "time");
  timeEl.textContent = time || "";
  timeEl.hidden = !time;
  return step;
}

function renderTrackingTimeline(order) {
  const timeline = byId("tracking-timeline");
  const steps = [];

  if (order.status === "cancelled") {
    const history = Array.isArray(order.history) ? order.history : [{ status: "pending", at: order.createdAt }];
    const seen = new Set();
    history.forEach(function (entry) {
      if (!entry || entry.status === "cancelled" || seen.has(entry.status)) return;
      seen.add(entry.status);
      const info = getStatusInfo(entry.status, order.fulfillment);
      steps.push(buildTimelineStep("done", info.title, info.desc, formatDateTime(entry.at)));
    });
    const cancelInfo = getStatusInfo("cancelled", order.fulfillment);
    steps.push(buildTimelineStep("cancelled", cancelInfo.title, cancelInfo.desc, getStatusTimestamp(order, "cancelled") || formatDateTime(order.updatedAt)));
    timeline.replaceChildren(...steps);
    return;
  }

  const currentIdx = Math.max(0, ORDER_STATUS_FLOW.indexOf(order.status));
  ORDER_STATUS_FLOW.forEach(function (status, index) {
    const info = getStatusInfo(status, order.fulfillment);
    let state = "upcoming";
    if (order.status === "completed" || index < currentIdx) state = "done";
    else if (index === currentIdx) state = "current";
    const time = state === "upcoming" ? "" : getStatusTimestamp(order, status);
    steps.push(buildTimelineStep(state, info.title, info.desc, time));
  });
  timeline.replaceChildren(...steps);
}

function renderTracking(orderId) {
  const user = getCurrentUser();
  if (!user || isWorkspaceRole(user.role)) return;
  const order = getOrderById(orderId);
  const found = !!order && order.userId === user.id;

  byId("tracking-content").hidden = !found;
  byId("tracking-not-found").hidden = found;
  setText("tr-breadcrumb-id", found ? order.id : "Not found");
  if (!found) return;

  const info = getStatusInfo(order.status, order.fulfillment);
  document.title = "Order " + order.id + " | " + CONFIG.storeName;
  setText("tr-status-title", info.title);
  setText("tr-status-desc", info.desc);

  const heroUse = document.querySelector("#view-tracking .status-hero__icon use");
  if (heroUse) {
    const iconName = order.status === "cancelled" ? "x-circle"
      : (order.status === "completed" ? "check-circle"
      : (order.fulfillment === "pickup" ? "store" : "truck"));
    heroUse.setAttribute("href", "#icon-" + iconName);
  }

  const isDelivery = order.fulfillment === "delivery";
  setText("tr-address-label", isDelivery ? "Delivering to" : "Store pickup location");
  setText("tr-address", isDelivery ? (order.customer.address || "-") : CONFIG.pickupLocation);

  renderTrackingTimeline(order);

  setStatusBadge(byId("tr-status-badge"), order.status, order.fulfillment);
  setText("tr-order-id", order.id);
  setText("tr-date", formatDateTime(order.createdAt));
  setText("tr-payment", getPaymentLabel(order.paymentMethod));

  const notes = order.customer && order.customer.notes ? order.customer.notes : "";
  byId("tr-notes-row").hidden = !notes;
  setText("tr-notes", notes);

  const items = Array.isArray(order.items) ? order.items : [];
  byId("tr-items").replaceChildren(...items.map(createSummaryItemElement));
  setText("tr-subtotal", formatPeso(order.subtotal));
  setText("tr-delivery-fee", Number(order.deliveryFee) > 0 ? formatPeso(order.deliveryFee) : "Free");
  setText("tr-total", formatPeso(order.total));
}


/* ==========================================================================
   16. ADMIN DASHBOARD
   ========================================================================== */
function renderStatusBars(orders) {
  const container = byId("sales-status-bars");
  const allStatuses = ORDER_STATUS_FLOW.concat(["cancelled"]);
  const total = Math.max(orders.length, 1);

  const rows = allStatuses.map(function (status) {
    const count = orders.filter(function (o) { return o.status === status; }).length;
    const pct = Math.round((count / total) * 100);
    const info = getStatusInfo(status, "delivery");

    const row = createElement("div", "bar-row");
    row.appendChild(createElement("span", "bar-row__label", status === "ready" ? "Ready / Out" : info.label));
    const track = createElement("div", "bar-row__track");
    const fill = createElement("div", "bar-row__fill");
    fill.dataset.status = status;
    fill.style.width = (count > 0 ? Math.max(pct, 4) : 0) + "%";
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(createElement("span", "bar-row__value", String(count)));
    return row;
  });

  container.replaceChildren(...rows);
}

function createRecentOrderElement(order) {
  const item = cloneTemplate("tpl-recent-order");
  const btn = getPart(item, "open");
  btn.dataset.orderId = order.id;
  getPart(item, "id").textContent = order.id;
  const customerName = order.customer && order.customer.name ? order.customer.name : "Customer";
  getPart(item, "meta").textContent = customerName + " \u00b7 " + formatDateTime(order.createdAt);
  getPart(item, "total").textContent = formatPeso(order.total);
  setStatusBadge(getPart(item, "status"), order.status, order.fulfillment);
  return item;
}

function renderAdminDashboard() {
  const user = getCurrentUser();
  if (!can(user, "dashboard.view")) return;

  const orders = getOrders();
  const products = getProducts().filter(isProductRecord);
  const nonCancelled = orders.filter(function (o) { return o.status !== "cancelled"; });
  const revenue = nonCancelled.reduce(function (sum, o) { return roundMoney(sum + (Number(o.total) || 0)); }, 0);
  const average = nonCancelled.length ? roundMoney(revenue / nonCancelled.length) : 0;

  setText("stat-total-orders", String(orders.length));
  setText("stat-pending-orders", String(orders.filter(function (o) { return o.status === "pending"; }).length));
  setText("stat-confirmed-orders", String(orders.filter(function (o) { return o.status === "confirmed"; }).length));
  setText("stat-completed-orders", String(orders.filter(function (o) { return o.status === "completed"; }).length));
  setText("stat-total-products", String(products.length));
  setText("stat-low-stock", String(products.filter(function (p) { return getStockState(p) === "low"; }).length));
  setText("stat-out-of-stock", String(products.filter(function (p) { return getStockState(p) === "out"; }).length));
  setText("stat-total-sales", formatPeso(revenue));

  setText("sales-revenue", formatPeso(revenue));
  setText("sales-orders-count", String(nonCancelled.length));
  setText("sales-average", formatPeso(average));

  renderStatusBars(orders);

  const recent = sortOrdersNewestFirst(orders).slice(0, 6);
  const recentList = byId("recent-orders");
  recentList.replaceChildren(...recent.map(createRecentOrderElement));
  recentList.hidden = recent.length === 0;
  byId("recent-orders-empty").hidden = recent.length !== 0;
}


/* ==========================================================================
   17. ADMIN ORDERS AND STATUS MANAGEMENT
   ========================================================================== */
let activeOrderModalId = "";

function updateOrderStatus(orderId, newStatus) {
  const actor = getCurrentUser();
  if (!can(actor, "orders.updateStatus")) {
    return { ok: false, error: "You do not have permission to update order status." };
  }
  const allStatuses = ORDER_STATUS_FLOW.concat(["cancelled"]);
  if (allStatuses.indexOf(newStatus) === -1) {
    return { ok: false, error: "Invalid order status." };
  }
  if (newStatus === "cancelled" && !can(actor, "orders.cancel")) {
    return { ok: false, error: "Only an administrator or manager can cancel an order." };
  }

  const orders = getOrders();
  const index = orders.findIndex(function (o) { return o.id === orderId; });
  if (index === -1) return { ok: false, error: "Order not found." };

  const order = orders[index];
  if (order.status === newStatus) return { ok: true, order: order, unchanged: true };
  if (order.status === "cancelled" && newStatus !== "cancelled") {
    return { ok: false, error: "Cancelled orders cannot be reopened." };
  }

  if (newStatus === "cancelled" && order.status !== "cancelled" && Array.isArray(order.items)) {
    const products = getProducts();
    let productsChanged = false;
    order.items.forEach(function (item) {
      const pIdx = products.findIndex(function (p) { return p.id === item.productId; });
      if (pIdx === -1) return;
      const qty = Math.max(0, Math.floor(Number(item.quantity) || 0));
      const updatedStock = Math.max(0, Math.floor(Number(products[pIdx].stock) || 0) + qty);
      products[pIdx] = Object.assign({}, products[pIdx], {
        stock: updatedStock,
        availability: updatedStock > 0 ? "available" : products[pIdx].availability,
        updatedAt: new Date().toISOString()
      });
      productsChanged = true;
    });
    if (productsChanged && !saveProducts(products)) {
      return { ok: false, error: "Could not restore product stock for the cancelled order." };
    }
  }

  const now = new Date().toISOString();
  const history = Array.isArray(order.history) ? order.history.slice() : [{ status: order.status, at: order.createdAt }];
  history.push({ status: newStatus, at: now });

  orders[index] = Object.assign({}, order, {
    status: newStatus,
    updatedAt: now,
    history: history
  });

  if (!saveOrders(orders)) return { ok: false, error: "Could not save order status." };
  return { ok: true, order: orders[index] };
}

function getAdminOrderStatusOptions(user, order) {
  const options = ORDER_STATUS_FLOW.map(function (status) {
    return { value: status, label: getStatusInfo(status, order.fulfillment).label };
  });
  if (can(user, "orders.cancel") || order.status === "cancelled") {
    options.push({ value: "cancelled", label: ORDER_STATUS_INFO.cancelled.label });
  }
  return options;
}

function openOrderModal(orderId) {
  const user = getCurrentUser();
  if (!can(user, "orders.view")) return;
  const order = getOrderById(orderId);
  if (!order) {
    showToast("That order could not be found.", "error");
    return;
  }

  activeOrderModalId = order.id;
  setText("order-modal-title", order.id);

  const customer = order.customer || {};
  setText("od-name", customer.name || "-");
  setText("od-email", customer.email || "Not Provided");
  setText("od-phone", customer.phone || "-");
  setText("od-date", formatDateTime(order.createdAt));
  setText("od-payment", getPaymentLabel(order.paymentMethod));

  const isDelivery = order.fulfillment === "delivery";
  setText("od-address-label", isDelivery ? "Delivery address" : "Pickup location");
  setText("od-address", isDelivery ? (customer.address || "-") : CONFIG.pickupLocation);
  setText("od-notes", customer.notes || "None");

  const items = Array.isArray(order.items) ? order.items : [];
  byId("od-items").replaceChildren(...items.map(createSummaryItemElement));
  setText("od-subtotal", formatPeso(order.subtotal));
  setText("od-delivery-fee", Number(order.deliveryFee) > 0 ? formatPeso(order.deliveryFee) : "Free");
  setText("od-total", formatPeso(order.total));

  const statusSelect = byId("od-status");
  fillSelect(statusSelect, getAdminOrderStatusOptions(user, order), order.status);
  const canEdit = can(user, "orders.updateStatus") && order.status !== "cancelled";
  statusSelect.disabled = !canEdit;
  byId("btn-order-save-status").hidden = !canEdit;

  openDialog("order-modal");
}

function createAdminOrderRow(order) {
  const row = cloneTemplate("tpl-admin-order-row");
  row.dataset.orderId = order.id;
  getPart(row, "id").textContent = order.id;
  getPart(row, "date").textContent = formatDateTime(order.createdAt);

  const customer = order.customer || {};
  getPart(row, "customer").textContent = customer.name || "Customer";
  getPart(row, "email").textContent = customer.email || customer.phone || "Not Provided";
  getPart(row, "items").textContent = pluralize(getOrderItemCount(order), "item");
  getPart(row, "payment").textContent = getPaymentLabel(order.paymentMethod);
  getPart(row, "total").textContent = formatPeso(order.total);
  setStatusBadge(getPart(row, "status"), order.status, order.fulfillment);
  return row;
}

function matchesOrderSearch(order, query) {
  const q = normalizeSearch(query);
  if (!q) return true;
  const customer = order.customer || {};
  const haystack = normalizeSearch([order.id, customer.name, customer.email, customer.phone].join(" "));
  return haystack.indexOf(q) !== -1;
}

function renderAdminOrders() {
  const user = getCurrentUser();
  if (!can(user, "orders.view")) return;

  const statusFilter = byId("ao-status-filter");
  const filterOptions = [{ value: "", label: "All statuses" }].concat(
    ORDER_STATUS_FLOW.concat(["cancelled"]).map(function (status) {
      return { value: status, label: ORDER_STATUS_INFO[status].label };
    })
  );
  fillSelect(statusFilter, filterOptions, statusFilter.value);

  const query = byId("ao-search").value;
  const wantedStatus = statusFilter.value;
  const filtered = sortOrdersNewestFirst(getOrders()).filter(function (order) {
    if (wantedStatus && order.status !== wantedStatus) return false;
    return matchesOrderSearch(order, query);
  });

  setText("ao-count", pluralize(filtered.length, "order"));
  byId("admin-orders-body").replaceChildren(...filtered.map(createAdminOrderRow));
  byId("admin-orders-table").closest(".table-wrap").hidden = filtered.length === 0;
  byId("ao-empty").hidden = filtered.length !== 0;
}

function initAdminOrders() {
  byId("ao-search").addEventListener("input", renderAdminOrders);
  byId("ao-status-filter").addEventListener("change", renderAdminOrders);

  byId("admin-orders-body").addEventListener("click", function (event) {
    const btn = event.target.closest('[data-action="view"]');
    if (!btn) return;
    const row = btn.closest("[data-order-id]");
    if (row) openOrderModal(row.dataset.orderId);
  });

  byId("recent-orders").addEventListener("click", function (event) {
    const btn = event.target.closest('[data-role="open"]');
    if (!btn || !btn.dataset.orderId) return;
    openOrderModal(btn.dataset.orderId);
  });

  byId("btn-order-save-status").addEventListener("click", async function () {
    if (!activeOrderModalId) return;
    const order = getOrderById(activeOrderModalId);
    const nextStatus = byId("od-status").value;
    if (!order) { closeDialog("order-modal"); return; }

    if (nextStatus === "cancelled" && order.status !== "cancelled") {
      const confirmed = await confirmAction({
        title: "Cancel this order?",
        message: "Cancelling order " + order.id + " will restore item stock and cannot be undone.",
        confirmLabel: "Cancel order",
        danger: true
      });
      if (!confirmed) return;
    }

    const result = updateOrderStatus(activeOrderModalId, nextStatus);
    if (!result.ok) {
      showToast(result.error, "error");
      return;
    }
    closeDialog("order-modal");
    if (!result.unchanged) showToast("Order status updated.", "success");
    refreshCurrentView();
  });
}

function initCommerce() {
  initCart();
  initCheckout();
  initAdminOrders();
}

/* ======================= END OF PART 3 OF 4 ======================= */

/* ==========================================================================
   PART 4 OF 4   Admin products (with subcategories), import/export, accounts, startup
   ========================================================================== */


/* ==========================================================================
   18. ADMIN PRODUCTS AND SUBCATEGORY MANAGEMENT
   ========================================================================== */
let productModalImageId = null;
let productPendingImageFile = null;
let productPreviewUrl = "";
let productRemoveImage = false;
let productSaveBusy = false;
let assetsDirHandle = null;
const ASSETS_HANDLE_KEY = "__assets_dir_handle__";

function supportsAssetsFolderSync() {
  return typeof window !== "undefined" && typeof window.showDirectoryPicker === "function";
}

async function saveAssetsDirHandle(handle) {
  try {
    await idbRun("readwrite", function (store) { return store.put({ id: ASSETS_HANDLE_KEY, handle: handle }); });
  } catch (error) { /* ignore */ }
}

async function restoreAssetsFolderHandle() {
  if (!supportsAssetsFolderSync()) return false;
  try {
    const record = await idbRun("readonly", function (store) { return store.get(ASSETS_HANDLE_KEY); });
    if (record && record.handle) {
      assetsDirHandle = record.handle;
      return true;
    }
  } catch (error) { /* ignore */ }
  return false;
}

async function ensureAssetsPermission(promptUser) {
  if (!assetsDirHandle) return false;
  try {
    if (typeof assetsDirHandle.queryPermission !== "function") return true;
    let perm = await assetsDirHandle.queryPermission({ mode: "readwrite" });
    if (perm !== "granted" && promptUser && typeof assetsDirHandle.requestPermission === "function") {
      perm = await assetsDirHandle.requestPermission({ mode: "readwrite" });
    }
    return perm === "granted";
  } catch (error) {
    return false;
  }
}

function updateAssetsConnectButton(user) {
  const btn = byId("btn-connect-assets");
  if (!btn) return;
  const allowed = supportsAssetsFolderSync() && (can(user, "products.create") || can(user, "products.edit"));
  btn.hidden = !allowed;
  if (!allowed) return;
  const label = btn.querySelector("span");
  if (!label) return;
  if (!assetsDirHandle) {
    label.textContent = "Connect assets folder";
    return;
  }
  ensureAssetsPermission(false).then(function (granted) {
    label.textContent = granted ? "Assets folder: Connected" : "Reconnect assets folder";
  });
}

function getProductAssetFilename(product) {
  const raw = String((product && product.sku) || (product && product.id) || "").trim();
  return raw.replace(/[^A-Za-z0-9._-]+/g, "_") + ".json";
}

async function writeFileInDir(dirHandle, filename, content) {
  const fileHandle = await dirHandle.getFileHandle(filename, { create: true });
  const writable = await fileHandle.createWritable();
  await writable.write(content);
  await writable.close();
}

async function removeFileInDir(dirHandle, filename) {
  try {
    await dirHandle.removeEntry(filename);
  } catch (error) {
    /* ignore if file does not exist */
  }
}

async function connectAssetsFolder() {
  if (!supportsAssetsFolderSync()) {
    showToast("Your browser does not support direct folder writing.", "error");
    return false;
  }
  try {
    if (assetsDirHandle && (await ensureAssetsPermission(true))) {
      await syncAssetsFolder(null, null, "");
      updateAssetsConnectButton(getCurrentUser());
      showToast("Reconnected to assets folder and synced product files.", "success");
      return true;
    }
    let picked = await window.showDirectoryPicker({ mode: "readwrite" });
    if (picked.name !== "assets") {
      try {
        picked = await picked.getDirectoryHandle("assets", { create: false });
      } catch (err) {
        picked = await picked.getDirectoryHandle("assets", { create: true });
      }
    }
    assetsDirHandle = picked;
    await saveAssetsDirHandle(picked);
    await syncAssetsFolder(null, null, "");
    updateAssetsConnectButton(getCurrentUser());
    showToast("Connected to assets folder. Products will save directly to files.", "success");
    return true;
  } catch (error) {
    if (error && error.name !== "AbortError") {
      console.error("Could not connect assets folder", error);
      showToast("Could not open the assets folder.", "error");
    }
    return false;
  }
}

/* Writes products.json, per-product JSON files, and SKU-named image files to the connected assets/ folder. */
async function syncAssetsFolder(savedProduct, pendingImageFile, removedFilename) {
  if (!assetsDirHandle) return false;
  if (!(await ensureAssetsPermission(false))) return false;
  try {
    const storeDir = await assetsDirHandle.getDirectoryHandle("store", { create: true });
    const perProductDir = await storeDir.getDirectoryHandle("products", { create: true });
    const imagesDir = await assetsDirHandle.getDirectoryHandle("images", { create: true });

    if (pendingImageFile && savedProduct && savedProduct.sku) {
      const ext = getFileExtension(pendingImageFile.name) || "jpg";
      const baseName = String(savedProduct.sku).trim().replace(/[^A-Za-z0-9._-]+/g, "_");
      const imageFilename = baseName + "." + ext;
      for (let i = 0; i < ASSET_IMAGE_EXTENSIONS.length; i++) {
        const oldName = baseName + "." + ASSET_IMAGE_EXTENSIONS[i];
        if (oldName !== imageFilename) await removeFileInDir(imagesDir, oldName);
      }
      await writeFileInDir(imagesDir, imageFilename, pendingImageFile);
      skuImageUrlCache.clear();
    }

    const allProducts = getProducts().filter(isProductRecord);
    await writeFileInDir(storeDir, "products.json", JSON.stringify(allProducts, null, 2));

    if (savedProduct) {
      await writeFileInDir(perProductDir, getProductAssetFilename(savedProduct), JSON.stringify(savedProduct, null, 2));
    } else {
      const keepFiles = new Set(allProducts.map(getProductAssetFilename));
      for (let i = 0; i < allProducts.length; i++) {
        await writeFileInDir(perProductDir, getProductAssetFilename(allProducts[i]), JSON.stringify(allProducts[i], null, 2));
      }
      for await (const entry of perProductDir.values()) {
        if (entry.kind === "file" && entry.name.endsWith(".json") && !keepFiles.has(entry.name)) {
          await removeFileInDir(perProductDir, entry.name);
        }
      }
    }

    if (removedFilename) {
      await removeFileInDir(perProductDir, removedFilename);
    }
    return true;
  } catch (error) {
    console.warn("Could not write to assets folder", error);
    return false;
  }
}

function findCategoryByNameOrId(value) {
  const raw = String(value == null ? "" : value).trim();
  if (!raw) return null;
  const wanted = normalizeSearch(raw);
  return getCategories().find(function (c) {
    return c.id === raw || normalizeSearch(c.name) === wanted;
  }) || null;
}

function populateCategoryDatalist() {
  const list = byId("category-options");
  if (!list) return;
  list.replaceChildren(...getCategories().map(function (c) {
    const option = document.createElement("option");
    option.value = c.name;
    return option;
  }));
}

function syncProductFormSubcategories(preferredSubId) {
  const select = byId("pf-subcategory");
  const cat = findCategoryByNameOrId(byId("pf-category").value);
  const subs = cat ? getSubcategories(cat.id) : [];
  const options = [{ value: "", label: "No subcategory" }].concat(
    subs.map(function (s) { return { value: s.id, label: s.name }; })
  );
  const target = preferredSubId !== undefined ? preferredSubId : select.value;
  fillSelect(select, options, target);
}

function revokeProductPreviewUrl() {
  if (productPreviewUrl) {
    URL.revokeObjectURL(productPreviewUrl);
    productPreviewUrl = "";
  }
}

function showProductImagePreview(src) {
  const img = byId("pf-image-preview");
  const placeholder = byId("pf-image-placeholder");
  const removeBtn = byId("btn-remove-image");
  if (src) {
    img.src = src;
    img.hidden = false;
    placeholder.hidden = true;
    removeBtn.hidden = false;
  } else {
    img.removeAttribute("src");
    img.hidden = true;
    placeholder.hidden = false;
    removeBtn.hidden = true;
  }
}

function setProductFormDisabledState(staffOnly) {
  ["pf-name", "pf-category", "pf-subcategory", "pf-sku", "pf-price", "pf-description", "pf-image", "btn-remove-image"]
    .forEach(function (id) {
      const el = byId(id);
      if (el) el.disabled = staffOnly;
    });
  byId("pf-stock").disabled = false;
  byId("pf-availability").disabled = false;
  byId("pf-staff-note").hidden = !staffOnly;
}

function openProductModal(productId) {
  const user = getCurrentUser();
  const isEdit = !!productId;
  if (isEdit && !can(user, "products.edit") && !can(user, "products.editStock")) {
    showToast("You do not have permission to edit products.", "error");
    return;
  }
  if (!isEdit && !can(user, "products.create")) {
    showToast("You do not have permission to add products.", "error");
    return;
  }

  const product = isEdit ? getProductById(productId) : null;
  if (isEdit && !product) {
    showToast("That product no longer exists.", "error");
    renderAdminProducts();
    return;
  }

  const form = byId("product-form");
  form.reset();
  clearFieldErrors(form);
  setFormError("pf-form-error", "");
  revokeProductPreviewUrl();
  productPendingImageFile = null;
  productRemoveImage = false;
  productModalImageId = product && product.imageId ? product.imageId : null;

  populateCategoryDatalist();
  setText("product-modal-title", isEdit ? "Edit product" : "Add product");
  setText("pf-image-limit", Math.round(CONFIG.maxImageBytes / 1024 / 1024) + " MB");

  byId("pf-id").value = product ? product.id : "";
  byId("pf-name").value = product ? (product.name || "") : "";
  byId("pf-category").value = product ? getCategoryName(product.categoryId) : "";
  syncProductFormSubcategories(product ? (product.subcategoryId || "") : "");
  byId("pf-sku").value = product ? (product.sku || "") : "";
  byId("pf-price").value = product ? String(product.price) : "";
  byId("pf-stock").value = product ? String(Math.floor(Number(product.stock) || 0)) : "0";
  byId("pf-availability").value = product && product.availability === "out_of_stock" ? "out_of_stock" : "available";
  byId("pf-description").value = product ? (product.description || "") : "";

  if (productModalImageId) {
    showProductImagePreview("");
    getImageUrl(productModalImageId).then(function (url) {
      if (byId("pf-id").value === product.id && !productPendingImageFile && !productRemoveImage && url) {
        showProductImagePreview(url);
        if (!can(getCurrentUser(), "products.edit")) byId("btn-remove-image").hidden = true;
      }
    });
  } else if (product && (product.sku || product.image)) {
    showProductImagePreview("");
    getSkuAssetImageUrl(product.sku, product.image).then(function (url) {
      if (byId("pf-id").value === product.id && !productPendingImageFile && !productRemoveImage && url) {
        showProductImagePreview(url);
        byId("btn-remove-image").hidden = true;
      }
    });
  } else {
    showProductImagePreview("");
  }

  const staffOnly = !can(user, "products.edit") && can(user, "products.editStock");
  setProductFormDisabledState(staffOnly);
  if (staffOnly) byId("btn-remove-image").hidden = true;

  openDialog("product-modal");
  byId(staffOnly ? "pf-stock" : "pf-name").focus();
}

async function handleProductImageChange(event) {
  const input = event.target;
  const file = input.files && input.files[0];
  setFieldError("pf-image", "");
  if (!file) return;

  const error = await validateImageFile(file);
  if (error) {
    setFieldError("pf-image", error);
    input.value = "";
    return;
  }

  revokeProductPreviewUrl();
  productPendingImageFile = file;
  productRemoveImage = false;
  productPreviewUrl = URL.createObjectURL(file);
  showProductImagePreview(productPreviewUrl);
}

async function handleProductSubmit(event) {
  event.preventDefault();
  if (productSaveBusy) return;

  const user = getCurrentUser();
  const editingId = byId("pf-id").value.trim();
  const isEdit = !!editingId;
  const staffOnly = isEdit && !can(user, "products.edit") && can(user, "products.editStock");

  if (isEdit && !can(user, "products.edit") && !can(user, "products.editStock")) {
    setFormError("pf-form-error", "You do not have permission to edit products.");
    return;
  }
  if (!isEdit && !can(user, "products.create")) {
    setFormError("pf-form-error", "You do not have permission to add products.");
    return;
  }

  const form = byId("product-form");
  clearFieldErrors(form);
  setFormError("pf-form-error", "");

  const stockRaw = byId("pf-stock").value.trim();
  const stockNum = Number(stockRaw);
  const availability = byId("pf-availability").value === "out_of_stock" ? "out_of_stock" : "available";
  const errors = {};

  if (stockRaw === "" || !Number.isFinite(stockNum) || stockNum < 0 || !Number.isInteger(stockNum)) {
    errors["pf-stock"] = "Enter a whole number of 0 or more.";
  }

  let payload = null;
  if (!staffOnly) {
    const name = cleanText(byId("pf-name").value, 80);
    const categoryName = cleanText(byId("pf-category").value, 40);
    const subcategoryId = byId("pf-subcategory").value;
    const sku = cleanText(byId("pf-sku").value, 30);
    const priceRaw = byId("pf-price").value.trim();
    const priceNum = Number(priceRaw);
    const description = cleanText(byId("pf-description").value, 500);

    if (!name) errors["pf-name"] = "Enter a product name.";
    if (!categoryName) errors["pf-category"] = "Choose or enter a category.";
    if (sku && isSkuTaken(sku, editingId)) errors["pf-sku"] = "Another product already uses that SKU.";
    if (priceRaw === "" || !Number.isFinite(priceNum) || priceNum < 0) errors["pf-price"] = "Enter a valid price (0 or higher).";
    if (!description) errors["pf-description"] = "Enter a product description.";

    const matchedCat = findCategoryByNameOrId(categoryName);
    if (subcategoryId && (!matchedCat || !subcategoryBelongsTo(subcategoryId, matchedCat.id))) {
      errors["pf-subcategory"] = "Choose a subcategory that belongs to the selected category.";
    }

    payload = {
      name: name,
      categoryName: categoryName,
      subcategoryId: subcategoryId,
      sku: sku,
      price: roundMoney(priceNum),
      stock: stockNum,
      availability: availability,
      description: description
    };
  }

  Object.keys(errors).forEach(function (id) { setFieldError(id, errors[id]); });
  if (Object.keys(errors).length) {
    focusFirstInvalid(form);
    return;
  }

  productSaveBusy = true;
  const saveBtn = byId("btn-product-save");
  setBusy(saveBtn, true);
  try {
    if (staffOnly) {
      const updated = updateProduct(editingId, { stock: stockNum, availability: availability });
      if (!updated) {
        setFormError("pf-form-error", "Could not update stock. Please try again.");
        return;
      }
      await syncAssetsFolder(updated, null, "");
      closeDialog("product-modal");
      showToast("Stock updated for " + updated.name + ".", "success");
      refreshCurrentView();
      return;
    }

    const category = findOrCreateCategory(payload.categoryName);
    if (!category) {
      setFormError("pf-form-error", "Could not save the product category.");
      return;
    }

    let nextImageId = productRemoveImage ? null : productModalImageId;
    if (productPendingImageFile) {
      try {
        nextImageId = await saveImageFile(productPendingImageFile);
      } catch (err) {
        console.error("Image save failed", err);
        setFormError("pf-form-error", "Could not store the product image. Try a smaller file.");
        return;
      }
    }

    const oldProduct = isEdit ? getProductById(editingId) : null;
    const oldFilename = oldProduct ? getProductAssetFilename(oldProduct) : "";
    const skuForAsset = payload.sku ? String(payload.sku).trim() : "";
    const extForAsset = productPendingImageFile ? (getFileExtension(productPendingImageFile.name) || "jpg") : "";
    const productData = {
      name: payload.name,
      categoryId: category.id,
      subcategoryId: subcategoryBelongsTo(payload.subcategoryId, category.id) ? payload.subcategoryId : "",
      sku: payload.sku,
      price: payload.price,
      stock: payload.stock,
      availability: payload.availability,
      description: payload.description,
      image: productPendingImageFile && skuForAsset
        ? ("assets/images/" + encodeURIComponent(skuForAsset) + "." + extForAsset)
        : (productRemoveImage ? "" : ((oldProduct && oldProduct.image) || (skuForAsset ? "assets/images/" + encodeURIComponent(skuForAsset) + ".jpg" : ""))),
      imageId: nextImageId
    };

    const saved = isEdit ? updateProduct(editingId, productData) : addProduct(productData);
    if (!saved) {
      if (productPendingImageFile && nextImageId) deleteImageIfUnused(nextImageId, "");
      setFormError("pf-form-error", "Could not save the product. Please check your permissions and storage.");
      return;
    }

    if (isEdit && productModalImageId && productModalImageId !== nextImageId) {
      deleteImageIfUnused(productModalImageId, saved.id);
    }

    const newFilename = getProductAssetFilename(saved);
    const removedOldFile = oldFilename && oldFilename !== newFilename ? oldFilename : "";
    const uploadedFile = productPendingImageFile;

    await syncAssetsFolder(saved, uploadedFile, removedOldFile);
    if (uploadedFile) skuImageUrlCache.clear();

    revokeProductPreviewUrl();
    productPendingImageFile = null;
    closeDialog("product-modal");
    showToast(isEdit ? "Product updated." : "Product added.", "success");
    refreshCurrentView();
  } finally {
    productSaveBusy = false;
    setBusy(saveBtn, false);
  }
}

async function handleDeleteProduct(productId) {
  const user = getCurrentUser();
  if (!can(user, "products.delete")) {
    showToast("You do not have permission to delete products.", "error");
    return;
  }
  const product = getProductById(productId);
  if (!product) return;

  const yes = await confirmAction({
    title: "Delete product?",
    message: "Remove \"" + product.name + "\" from the store catalog? Existing historical orders will keep their saved copy.",
    confirmLabel: "Delete product",
    danger: true
  });
  if (!yes) return;

  if (!removeProduct(productId)) {
    showToast("Could not delete product.", "error");
    return;
  }
  await syncAssetsFolder(null, null, getProductAssetFilename(product));
  if (product.imageId) deleteImageIfUnused(product.imageId, productId);
  showToast("Product removed.", "info");
  refreshCurrentView();
}

function createAdminProductRow(product, user) {
  const row = cloneTemplate("tpl-admin-product-row");
  row.dataset.productId = product.id;

  setImage(getPart(row, "image"), product.imageId, product.name, product.sku, product.image);
  getPart(row, "name").textContent = product.name;
  getPart(row, "sku").textContent = product.sku ? "SKU: " + product.sku : "No SKU";
  getPart(row, "category").textContent = getCategoryName(product.categoryId);
  getPart(row, "subcategory").textContent = getSubcategoryName(product.subcategoryId);
  getPart(row, "price").textContent = formatPeso(product.price);
  getPart(row, "stock").textContent = String(Math.floor(Number(product.stock) || 0));

  const avail = getAvailabilityInfo(product);
  const badge = getPart(row, "availability");
  badge.dataset.status = avail.status;
  badge.textContent = avail.label;

  const editBtn = row.querySelector('[data-action="edit"]');
  const deleteBtn = row.querySelector('[data-action="delete"]');
  const canEdit = can(user, "products.edit") || can(user, "products.editStock");
  editBtn.hidden = !canEdit;
  deleteBtn.hidden = !can(user, "products.delete");
  return row;
}

function renderAdminProducts() {
  const user = getCurrentUser();
  if (!can(user, "products.view")) return;

  byId("btn-import-products").hidden = !can(user, "products.import");
  byId("btn-export-products").hidden = !can(user, "products.export");
  byId("btn-add-product").hidden = !can(user, "products.create");
  updateAssetsConnectButton(user);

  const catFilter = byId("ap-category-filter");
  const subFilter = byId("ap-subcategory-filter");
  const categories = getCategories();

  fillSelect(
    catFilter,
    [{ value: "", label: "All categories" }].concat(categories.map(function (c) { return { value: c.id, label: c.name }; })),
    catFilter.value
  );

  const selectedCatId = catFilter.value;
  const subOptions = [{ value: "", label: "All subcategories" }].concat(
    getSubcategories(selectedCatId).map(function (s) { return { value: s.id, label: s.name }; })
  );
  fillSelect(subFilter, subOptions, subFilter.value);

  const query = byId("ap-search").value;
  const selectedSubId = subFilter.value;
  const visible = getProducts().filter(isProductRecord).filter(function (p) {
    if (selectedCatId && p.categoryId !== selectedCatId) return false;
    if (selectedSubId && p.subcategoryId !== selectedSubId) return false;
    return matchesProductSearch(p, query);
  });

  setText("ap-count", pluralize(visible.length, "product"));
  byId("admin-products-body").replaceChildren(...visible.map(function (p) { return createAdminProductRow(p, user); }));
  byId("admin-products-table").closest(".table-wrap").hidden = visible.length === 0;
  byId("ap-empty").hidden = visible.length !== 0;
}

function initAdminProducts() {
  byId("ap-search").addEventListener("input", renderAdminProducts);
  byId("ap-category-filter").addEventListener("change", function () {
    byId("ap-subcategory-filter").value = "";
    renderAdminProducts();
  });
  byId("ap-subcategory-filter").addEventListener("change", renderAdminProducts);

  byId("btn-add-product").addEventListener("click", function () { openProductModal(""); });
  const connectAssetsBtn = byId("btn-connect-assets");
  if (connectAssetsBtn) connectAssetsBtn.addEventListener("click", connectAssetsFolder);
  byId("admin-products-body").addEventListener("click", function (event) {
    const btn = event.target.closest("[data-action]");
    if (!btn) return;
    const row = btn.closest("[data-product-id]");
    if (!row) return;
    const productId = row.dataset.productId;
    if (btn.dataset.action === "edit") openProductModal(productId);
    else if (btn.dataset.action === "delete") handleDeleteProduct(productId);
  });

  byId("pf-category").addEventListener("input", function () { syncProductFormSubcategories(); });
  byId("pf-category").addEventListener("change", function () { syncProductFormSubcategories(); });
  byId("pf-image").addEventListener("change", handleProductImageChange);
  byId("btn-remove-image").addEventListener("click", function () {
    revokeProductPreviewUrl();
    productPendingImageFile = null;
    productRemoveImage = true;
    byId("pf-image").value = "";
    setFieldError("pf-image", "");
    showProductImagePreview("");
  });
  byId("product-form").addEventListener("submit", handleProductSubmit);
  byId("product-modal").addEventListener("close", function () {
    revokeProductPreviewUrl();
    productPendingImageFile = null;
  });
}


/* ==========================================================================
   19. PRODUCT IMPORT AND EXPORT (CSV and JSON)
   ========================================================================== */
const CSV_HEADERS = ["id", "name", "description", "category", "subcategory", "price", "stock", "sku", "availability", "imageId"];
const MAX_IMPORT_PREVIEW_ROWS = 100;
let importState = null;

function toCSVCell(value) {
  const str = String(value == null ? "" : value);
  if (/[",\r\n]/.test(str)) return '"' + str.replace(/"/g, '""') + '"';
  return str;
}

function buildCSV(headers, rows) {
  const lines = [headers.map(toCSVCell).join(",")];
  rows.forEach(function (row) {
    lines.push(headers.map(function (h) { return toCSVCell(row[h]); }).join(","));
  });
  return "\uFEFF" + lines.join("\r\n");
}

function parseCSV(text) {
  const clean = String(text || "").replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean.charAt(i);
    if (inQuotes) {
      if (ch === '"') {
        if (clean.charAt(i + 1) === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r") {
      if (clean.charAt(i + 1) === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  if (inQuotes) throw new Error("Unclosed quote in CSV file.");
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  const nonEmpty = rows.filter(function (r) {
    return r.some(function (cell) { return String(cell).trim() !== ""; });
  });
  if (nonEmpty.length < 2) return [];

  const rawHeaders = nonEmpty[0].map(function (h) { return String(h || "").trim(); });
  return nonEmpty.slice(1).map(function (cells) {
    const obj = {};
    rawHeaders.forEach(function (header, idx) {
      if (header) obj[header] = cells[idx] !== undefined ? cells[idx] : "";
    });
    return obj;
  });
}

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
}

function readImageRecordAsDataUrl(imageId) {
  if (!imageId) return Promise.resolve(null);
  return idbRun("readonly", function (store) { return store.get(imageId); })
    .then(function (record) {
      if (!record || !record.blob) return null;
      return new Promise(function (resolve) {
        const reader = new FileReader();
        reader.onload = function () { resolve(typeof reader.result === "string" ? reader.result : null); };
        reader.onerror = function () { resolve(null); };
        reader.readAsDataURL(record.blob);
      });
    })
    .catch(function () { return null; });
}

function imageExistsInDb(imageId) {
  if (!imageId) return Promise.resolve(false);
  return idbRun("readonly", function (store) { return store.get(imageId); })
    .then(function (record) { return !!(record && record.blob); })
    .catch(function () { return false; });
}

async function saveImageDataUrl(dataUrl, productName) {
  const match = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=\s]+)$/i.exec(String(dataUrl || "").trim());
  if (!match) return null;
  const type = match[1].toLowerCase();
  const base64 = match[2].replace(/\s+/g, "");
  let binary;
  try {
    binary = atob(base64);
  } catch (err) {
    return null;
  }
  if (!binary.length || binary.length > CONFIG.maxImageBytes) return null;
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  const blob = new Blob([bytes], { type: type });
  const ext = type === "image/png" ? "png" : (type === "image/webp" ? "webp" : "jpg");
  const id = generateId("img");
  const record = {
    id: id,
    blob: blob,
    type: type,
    name: (slugify(productName) || "product") + "." + ext,
    size: bytes.length,
    createdAt: new Date().toISOString()
  };
  await idbRun("readwrite", function (store) { return store.put(record); });
  return id;
}

function openExportModal() {
  if (!can(getCurrentUser(), "products.export")) {
    showToast("You do not have permission to export products.", "error");
    return;
  }
  const products = getProducts().filter(isProductRecord);
  setText("exp-summary", "Ready to export " + pluralize(products.length, "product") + " from " + CONFIG.storeName + ".");
  openDialog("export-modal");
}

async function handleExportDownload() {
  if (!can(getCurrentUser(), "products.export")) {
    showToast("You do not have permission to export products.", "error");
    return;
  }
  const formatInput = document.querySelector('#export-modal input[name="exp-format"]:checked');
  const format = formatInput ? formatInput.value : "csv";
  const products = getProducts().filter(isProductRecord);
  const stamp = new Date().toISOString().slice(0, 10);
  const btn = byId("btn-export-download");
  setBusy(btn, true);

  try {
    if (format === "csv") {
      const rows = products.map(function (p) {
        return {
          id: p.id || "",
          name: p.name || "",
          description: p.description || "",
          category: getCategoryName(p.categoryId),
          subcategory: getSubcategoryName(p.subcategoryId),
          price: Number(p.price) || 0,
          stock: Math.floor(Number(p.stock) || 0),
          sku: p.sku || "",
          availability: p.availability === "out_of_stock" ? "out_of_stock" : "available",
          imageId: p.imageId || ""
        };
      });
      triggerDownload("neni-store-products-" + stamp + ".csv", buildCSV(CSV_HEADERS, rows), "text/csv;charset=utf-8");
      closeDialog("export-modal");
      showToast("Exported " + pluralize(products.length, "product") + " to CSV.", "success");
      return;
    }

    const exported = await Promise.all(products.map(async function (p) {
      const imageData = p.imageId ? await readImageRecordAsDataUrl(p.imageId) : null;
      return {
        id: p.id,
        name: p.name,
        description: p.description || "",
        categoryId: p.categoryId || "",
        category: getCategoryName(p.categoryId),
        subcategoryId: p.subcategoryId || "",
        subcategory: getSubcategoryName(p.subcategoryId),
        price: Number(p.price) || 0,
        stock: Math.floor(Number(p.stock) || 0),
        sku: p.sku || "",
        availability: p.availability === "out_of_stock" ? "out_of_stock" : "available",
        imageId: p.imageId || "",
        imageData: imageData
      };
    }));

    const payload = {
      format: "neni-store-products",
      version: 1,
      exportedAt: new Date().toISOString(),
      products: exported
    };
    triggerDownload("neni-store-products-" + stamp + ".json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
    closeDialog("export-modal");
    showToast("Exported " + pluralize(products.length, "product") + " to JSON.", "success");
  } catch (err) {
    console.error("Export failed", err);
    showToast("Could not export products. Please try again.", "error");
  } finally {
    setBusy(btn, false);
  }
}

/* ---- Import parsing, validation & preview ---- */
function normalizeRecordKeys(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  Object.keys(raw).forEach(function (key) {
    const k = String(key).toLowerCase().replace(/[^a-z0-9]/g, "");
    out[k] = raw[key];
  });
  return out;
}

function pickField(norm, aliases) {
  for (let i = 0; i < aliases.length; i++) {
    if (aliases[i] in norm && norm[aliases[i]] !== undefined && norm[aliases[i]] !== null) {
      return norm[aliases[i]];
    }
  }
  return "";
}

function normalizeAvailabilityValue(rawValue, stockNum) {
  const text = normalizeSearch(rawValue).replace(/[\s-]+/g, "_");
  if (!text) return stockNum > 0 ? "available" : "out_of_stock";
  if (["available", "in_stock", "instock", "active", "yes", "true", "1"].indexOf(text) !== -1) return "available";
  if (["out_of_stock", "outofstock", "unavailable", "inactive", "no", "false", "0"].indexOf(text) !== -1) return "out_of_stock";
  return "";
}

function buildImportPlan(rawRecords, mode) {
  const existingProducts = getProducts().filter(isProductRecord);
  const categories = getCategories();
  const seenIds = new Set();
  const seenSkus = new Set();

  const rows = rawRecords.map(function (raw, idx) {
    const rowNum = idx + 1;
    const norm = normalizeRecordKeys(raw);
    const id = cleanText(pickField(norm, ["id", "productid"]), 60);
    const name = cleanText(pickField(norm, ["name", "productname", "title"]), 80);
    const description = cleanText(pickField(norm, ["description", "desc"]), 500);
    const sku = cleanText(pickField(norm, ["sku", "productcode", "code"]), 30);
    const categoryRaw = cleanText(pickField(norm, ["category", "maincategory", "categoryname", "categoryid"]), 40);
    const subcategoryRaw = cleanText(pickField(norm, ["subcategory", "subcategoryname", "subcategoryid"]), 60);
    const priceRaw = String(pickField(norm, ["price", "unitprice"])).trim();
    const stockRaw = String(pickField(norm, ["stock", "stockquantity", "quantity", "qty"])).trim();
    const availRaw = String(pickField(norm, ["availability", "productavailability", "status"])).trim();
    const imageId = cleanText(pickField(norm, ["imageid", "imageref", "imagereference", "image"]), 80);
    const imageData = typeof norm.imagedata === "string" ? norm.imagedata.trim() : "";

    const issues = [];
    if (!name) issues.push("Missing product name");
    if (!categoryRaw) issues.push("Missing category");

    const priceNum = Number(priceRaw);
    if (priceRaw === "" || !Number.isFinite(priceNum) || priceNum < 0) issues.push("Invalid price");

    const stockNum = Number(stockRaw);
    if (stockRaw === "" || !Number.isFinite(stockNum) || stockNum < 0 || !Number.isInteger(stockNum)) issues.push("Invalid stock");

    const availability = normalizeAvailabilityValue(availRaw, Number.isFinite(stockNum) ? stockNum : 0);
    if (!availability) issues.push("Invalid availability");

    let resolvedCategory = null;
    if (categoryRaw) {
      resolvedCategory = categories.find(function (c) {
        return c.id === categoryRaw || normalizeSearch(c.name) === normalizeSearch(categoryRaw);
      }) || null;
    }

    let resolvedSubcategory = null;
    if (subcategoryRaw && normalizeSearch(subcategoryRaw) !== "none") {
      resolvedSubcategory = findSubcategory(subcategoryRaw);
      if (!resolvedSubcategory) {
        issues.push("Unknown subcategory \"" + subcategoryRaw + "\"");
      } else if (resolvedCategory && resolvedSubcategory.categoryId !== resolvedCategory.id) {
        issues.push("Subcategory does not belong to " + resolvedCategory.name);
      } else if (!resolvedCategory && categoryRaw) {
        issues.push("Subcategory requires matching main category");
      }
    }

    if (id) {
      if (seenIds.has(id)) issues.push("Duplicate Product ID in file");
      seenIds.add(id);
    }
    const skuKey = normalizeSearch(sku);
    if (skuKey) {
      if (seenSkus.has(skuKey)) issues.push("Duplicate SKU in file");
      seenSkus.add(skuKey);
    }

    const matchById = id ? existingProducts.find(function (p) { return p.id === id; }) : null;
    const matchBySku = skuKey ? existingProducts.find(function (p) { return normalizeSearch(p.sku) === skuKey; }) : null;
    if (matchById && matchBySku && matchById.id !== matchBySku.id) {
      issues.push("Product ID and SKU match two different existing products");
    }
    const existingMatch = matchById || matchBySku || null;

    let status = "new";
    let note = "Will be added";
    if (issues.length > 0) {
      status = "invalid";
      note = issues.join("; ");
    } else if (existingMatch) {
      const matchedBy = matchById ? "Matching Product ID" : "Matching SKU";
      if (mode === "update") {
        status = "update";
        note = matchedBy + " — will update";
      } else {
        status = "skip";
        note = matchedBy + " — will skip";
      }
    }

    return {
      rowNum: rowNum,
      status: status,
      note: note,
      existingId: existingMatch ? existingMatch.id : "",
      data: {
        id: id,
        name: name,
        description: description,
        categoryRaw: categoryRaw,
        categoryId: resolvedCategory ? resolvedCategory.id : "",
        subcategoryId: resolvedSubcategory ? resolvedSubcategory.id : "",
        price: Number.isFinite(priceNum) ? roundMoney(priceNum) : priceRaw,
        stock: Number.isInteger(stockNum) ? stockNum : stockRaw,
        sku: sku,
        availability: availability || "available",
        imageId: imageId,
        imageData: imageData
      }
    };
  });

  return { mode: mode, rows: rows };
}

function setImportStep(step) {
  byId("imp-step-choose").hidden = step !== "choose";
  byId("imp-step-preview").hidden = step !== "preview";
  byId("imp-step-result").hidden = step !== "result";
  byId("btn-import-back").hidden = step !== "preview";
  byId("btn-import-confirm").hidden = step !== "preview";
  setText("btn-import-cancel", step === "result" ? "Close" : "Cancel");
}

function createImportPreviewRow(entry) {
  const row = cloneTemplate("tpl-import-row");
  row.dataset.state = entry.status;
  getPart(row, "row").textContent = String(entry.rowNum);
  getPart(row, "name").textContent = entry.data.name || "(Missing name)";
  const idSku = [entry.data.sku ? "SKU: " + entry.data.sku : "", entry.data.id ? "ID: " + entry.data.id : ""].filter(Boolean).join(" · ");
  getPart(row, "sku").textContent = idSku || "New ID";
  getPart(row, "category").textContent = entry.data.categoryRaw || "(Missing)";
  getPart(row, "subcategory").textContent = entry.data.subcategoryId ? getSubcategoryName(entry.data.subcategoryId) : "";
  getPart(row, "price").textContent = typeof entry.data.price === "number" ? formatPeso(entry.data.price) : String(entry.data.price || "-");
  getPart(row, "stock").textContent = String(entry.data.stock === "" ? "-" : entry.data.stock);

  const badge = getPart(row, "result");
  const badgeMap = {
    "new": { status: "import-new", label: "New" },
    "update": { status: "import-update", label: "Update" },
    "skip": { status: "import-skip", label: "Skip" },
    "invalid": { status: "import-invalid", label: "Invalid" }
  };
  const info = badgeMap[entry.status] || badgeMap.invalid;
  badge.dataset.status = info.status;
  badge.textContent = info.label;
  getPart(row, "note").textContent = entry.note;
  return row;
}

function renderImportPreview(fileName, plan) {
  const rows = plan.rows;
  const newCount = rows.filter(function (r) { return r.status === "new"; }).length;
  const updateCount = rows.filter(function (r) { return r.status === "update"; }).length;
  const skipCount = rows.filter(function (r) { return r.status === "skip"; }).length;
  const invalidCount = rows.filter(function (r) { return r.status === "invalid"; }).length;
  const existingCount = updateCount + skipCount;

  setText("imp-file-name", "File: " + fileName);
  setText("imp-count-total", String(rows.length));
  setText("imp-count-new", String(newCount));
  setText("imp-count-existing", String(existingCount));
  setText("imp-count-invalid", String(invalidCount));

  const badStat = document.querySelector("#imp-step-preview .import-stat--bad");
  if (badStat) badStat.dataset.alert = String(invalidCount > 0);

  setText(
    "imp-mode-note-text",
    plan.mode === "update"
      ? "Duplicate handling: matching products will be updated; invalid rows will not be imported."
      : "Duplicate handling: matching products will be skipped; invalid rows will not be imported."
  );

  const previewRows = rows.slice(0, MAX_IMPORT_PREVIEW_ROWS);
  byId("imp-preview-body").replaceChildren(...previewRows.map(createImportPreviewRow));
  const more = byId("imp-preview-more");
  more.hidden = rows.length <= MAX_IMPORT_PREVIEW_ROWS;
  if (!more.hidden) setText("imp-preview-more", "Showing first " + MAX_IMPORT_PREVIEW_ROWS + " of " + rows.length + " rows.");

  const actionable = newCount + updateCount;
  byId("btn-import-confirm").disabled = actionable === 0;
  setImportStep("preview");
}

function openImportModal() {
  if (!can(getCurrentUser(), "products.import")) {
    showToast("You do not have permission to import products.", "error");
    return;
  }
  importState = null;
  byId("imp-file").value = "";
  setFieldError("imp-file", "");
  setFormError("imp-error", "");
  setImportStep("choose");
  openDialog("import-modal");
}

async function handleImportFileSelected(event) {
  const file = event.target.files && event.target.files[0];
  setFieldError("imp-file", "");
  setFormError("imp-error", "");
  if (!file) return;

  const ext = getFileExtension(file.name);
  if (ext !== "csv" && ext !== "json") {
    setFieldError("imp-file", "Please choose a .csv or .json file.");
    event.target.value = "";
    return;
  }
  if (file.size === 0) {
    setFieldError("imp-file", "That file is empty.");
    event.target.value = "";
    return;
  }

  let rawRecords;
  try {
    const text = await file.text();
    if (ext === "csv") {
      rawRecords = parseCSV(text);
    } else {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) rawRecords = parsed;
      else if (parsed && Array.isArray(parsed.products)) rawRecords = parsed.products;
      else throw new Error("JSON must be an array of products or an object with a \"products\" list.");
    }
  } catch (err) {
    setFieldError("imp-file", "Could not read file: " + (err && err.message ? err.message : "invalid format."));
    event.target.value = "";
    return;
  }

  if (!rawRecords.length) {
    setFieldError("imp-file", "No product records were found in that file.");
    event.target.value = "";
    return;
  }

  const modeInput = document.querySelector('#import-modal input[name="imp-mode"]:checked');
  const mode = modeInput && modeInput.value === "update" ? "update" : "skip";
  const plan = buildImportPlan(rawRecords, mode);
  importState = { fileName: file.name, plan: plan };
  renderImportPreview(file.name, plan);
}

async function handleImportConfirm() {
  if (!importState || !can(getCurrentUser(), "products.import")) {
    setFormError("imp-error", "You do not have permission to import products.");
    return;
  }

  const btn = byId("btn-import-confirm");
  setBusy(btn, true);
  setFormError("imp-error", "");

  try {
    const products = getProducts().filter(isProductRecord);
    const now = new Date().toISOString();
    let added = 0;
    let updated = 0;
    let skipped = 0;
    const failed = [];

    for (let i = 0; i < importState.plan.rows.length; i++) {
      const entry = importState.plan.rows[i];
      if (entry.status === "invalid") {
        failed.push("Row " + entry.rowNum + (entry.data.name ? " (" + entry.data.name + ")" : "") + ": " + entry.note);
        continue;
      }
      if (entry.status === "skip") {
        skipped++;
        continue;
      }

      const d = entry.data;
      const cat = d.categoryId ? { id: d.categoryId } : findOrCreateCategory(d.categoryRaw);
      if (!cat) {
        failed.push("Row " + entry.rowNum + " (" + d.name + "): Could not resolve category \"" + d.categoryRaw + "\".");
        continue;
      }

      let resolvedImageId = null;
      if (d.imageData) {
        resolvedImageId = await saveImageDataUrl(d.imageData, d.name);
      } else if (d.imageId && (await imageExistsInDb(d.imageId))) {
        resolvedImageId = d.imageId;
      }

      if (entry.status === "update") {
        const idx = products.findIndex(function (p) { return p.id === entry.existingId; });
        if (idx === -1) {
          failed.push("Row " + entry.rowNum + " (" + d.name + "): Matching product no longer exists.");
          continue;
        }
        const prev = products[idx];
        const nextImageId = resolvedImageId || prev.imageId || null;
        products[idx] = Object.assign({}, prev, {
          name: d.name,
          description: d.description !== "" ? d.description : (prev.description || ""),
          categoryId: cat.id,
          subcategoryId: subcategoryBelongsTo(d.subcategoryId, cat.id) ? d.subcategoryId : "",
          price: d.price,
          stock: d.stock,
          availability: d.availability,
          sku: d.sku || prev.sku || "",
          imageId: nextImageId,
          updatedAt: now
        });
        updated++;
      } else {
        let newId = d.id || generateId("p");
        if (products.some(function (p) { return p.id === newId; })) newId = generateId("p");
        products.push({
          id: newId,
          sku: d.sku,
          name: d.name,
          description: d.description,
          categoryId: cat.id,
          subcategoryId: subcategoryBelongsTo(d.subcategoryId, cat.id) ? d.subcategoryId : "",
          price: d.price,
          stock: d.stock,
          availability: d.availability,
          imageId: resolvedImageId,
          createdAt: now,
          updatedAt: now
        });
        added++;
      }
    }

    if ((added > 0 || updated > 0) && !saveProducts(products)) {
      setFormError("imp-error", "Could not save imported products. Browser storage may be full or blocked.");
      return;
    }
    let assetsSynced = false;
    if (added > 0 || updated > 0) {
      assetsSynced = await syncAssetsFolder(null, null, "");
    }

    setText("imp-res-added", String(added));
    setText("imp-res-updated", String(updated));
    setText("imp-res-skipped", String(skipped));
    setText("imp-res-failed", String(failed.length));

    const badStat = document.querySelector("#imp-step-result .import-stat--bad");
    if (badStat) badStat.dataset.alert = String(failed.length > 0);

    const banner = byId("imp-result-banner");
    banner.className = "notice " + (failed.length > 0 ? "notice--warning" : "notice--success");
    setText(
      "imp-result-text",
      "Import complete: " + pluralize(added, "product") + " added, " +
      pluralize(updated, "product") + " updated, " +
      skipped + " skipped, " + failed.length + " failed."
    );

    const failedWrap = byId("imp-failed-wrap");
    failedWrap.hidden = failed.length === 0;
    byId("imp-failed-list").replaceChildren(...failed.map(function (msg) {
      return createElement("li", "", msg);
    }));

    setImportStep("result");
    refreshCurrentView();
    if (added + updated > 0) {
      showToast(
        assetsSynced
          ? "Product import finished and saved to assets JSON files."
          : "Product import finished in browser. Click 'Connect assets folder' to also update your JSON files.",
        assetsSynced ? "success" : "info"
      );
    }
  } catch (err) {
    console.error("Import failed", err);
    setFormError("imp-error", "Something went wrong during import. No changes were saved.");
  } finally {
    setBusy(btn, false);
  }
}

function initImportExport() {
  byId("btn-import-products").addEventListener("click", openImportModal);
  byId("btn-export-products").addEventListener("click", openExportModal);
  byId("btn-export-download").addEventListener("click", handleExportDownload);

  byId("btn-download-template").addEventListener("click", function () {
    const sampleRow = [{
      id: "",
      name: "Sample Product Name",
      description: "Short product description",
      category: "Foods",
      subcategory: "Canned Goods",
      price: 25,
      stock: 20,
      sku: "NEW-001",
      availability: "available",
      imageId: ""
    }];
    triggerDownload("neni-store-import-template.csv", buildCSV(CSV_HEADERS, sampleRow), "text/csv;charset=utf-8");
  });

  byId("imp-file").addEventListener("change", handleImportFileSelected);
  byId("btn-import-back").addEventListener("click", function () {
    byId("imp-file").value = "";
    importState = null;
    setFieldError("imp-file", "");
    setFormError("imp-error", "");
    setImportStep("choose");
  });
  byId("btn-import-confirm").addEventListener("click", handleImportConfirm);
}


/* ==========================================================================
   20. ADMIN ACCOUNTS MANAGEMENT
   ========================================================================== */
let activeAccountModalId = "";

function setRoleBadge(element, role) {
  const validRole = isValidRole(role) ? role : ROLES.customer;
  element.dataset.status = "role-" + validRole;
  element.textContent = getRoleLabel(validRole);
}

function setAccountStatusBadge(element, active) {
  element.dataset.status = active ? "account-active" : "account-inactive";
  element.textContent = active ? "Active" : "Deactivated";
}

function createAdminAccountRow(account, currentUserId) {
  const row = cloneTemplate("tpl-admin-account-row");
  row.dataset.accountId = account.id;
  getPart(row, "username").textContent = account.username + (account.id === currentUserId ? " (You)" : "");
  getPart(row, "email").textContent = account.email ? account.email : "Not Provided";
  setRoleBadge(getPart(row, "role"), getAccountRole(account));
  setAccountStatusBadge(getPart(row, "status"), isAccountActive(account));
  getPart(row, "created").textContent = formatDateTime(account.createdAt) || "-";
  return row;
}

function renderAdminAccounts() {
  const user = getCurrentUser();
  if (!can(user, "accounts.view")) return;

  const roleFilter = byId("aa-role-filter");
  fillSelect(
    roleFilter,
    [{ value: "", label: "All roles" }].concat(ROLE_ORDER.map(function (r) { return { value: r, label: getRoleLabel(r) }; })),
    roleFilter.value
  );

  const query = normalizeSearch(byId("aa-search").value);
  const wantedRole = roleFilter.value;
  const wantedStatus = byId("aa-status-filter").value;

  const filtered = listAccountsForAdmin().filter(function (account) {
    const role = getAccountRole(account);
    const status = isAccountActive(account) ? "active" : "inactive";
    if (wantedRole && role !== wantedRole) return false;
    if (wantedStatus && status !== wantedStatus) return false;
    if (query) {
      const hay = normalizeSearch([account.username, account.email || ""].join(" "));
      if (hay.indexOf(query) === -1) return false;
    }
    return true;
  }).sort(function (a, b) {
    if (isProtectedAdmin(a) !== isProtectedAdmin(b)) return isProtectedAdmin(a) ? -1 : 1;
    return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
  });

  setText("aa-count", pluralize(filtered.length, "account"));
  byId("admin-accounts-body").replaceChildren(...filtered.map(function (acc) {
    return createAdminAccountRow(acc, user.id);
  }));
  byId("admin-accounts-table").closest(".table-wrap").hidden = filtered.length === 0;
  byId("aa-empty").hidden = filtered.length !== 0;
}

function openAccountModal(accountId) {
  const actor = getCurrentUser();
  if (!can(actor, "accounts.view")) return;
  const account = getAccountById(accountId);
  if (!account) {
    showToast("That account could not be found.", "error");
    return;
  }

  activeAccountModalId = account.id;
  setFormError("am-error", "");
  setText("account-modal-title", account.username);
  setText("am-username", account.username);
  setText("am-email", account.email || "Not Provided");
  setText("am-status", isAccountActive(account) ? "Active" : "Deactivated");
  setText("am-created", formatDateTime(account.createdAt) || "-");

  const userOrders = sortOrdersNewestFirst(getOrders().filter(function (o) { return o.userId === account.id; }));
  setText("am-order-count", String(userOrders.length));
  const ordersList = byId("am-orders");
  ordersList.replaceChildren(...userOrders.slice(0, 20).map(createRecentOrderElement));
  ordersList.hidden = userOrders.length === 0;
  byId("am-orders-empty").hidden = userOrders.length !== 0;

  const isAdminAcc = isProtectedAdmin(account);
  const isSelf = account.id === actor.id;
  const canManage = can(actor, "accounts.manage") && !isAdminAcc && !isSelf;
  const roleSelect = byId("am-role");

  if (isAdminAcc) {
    fillSelect(roleSelect, [{ value: ROLES.admin, label: getRoleLabel(ROLES.admin) }], ROLES.admin);
    roleSelect.disabled = true;
    setText("am-role-hint", "A configured administrator account cannot be changed or deactivated.");
  } else {
    fillSelect(
      roleSelect,
      ASSIGNABLE_ROLES.map(function (r) { return { value: r, label: getRoleLabel(r) }; }),
      getAccountRole(account)
    );
    roleSelect.disabled = !canManage;
    setText(
      "am-role-hint",
      isSelf ? "You cannot modify your own role or account status."
        : "Only the administrator can change roles. Administrator privileges cannot be assigned to other accounts."
    );
  }

  const saveBtn = byId("btn-account-save-role");
  const toggleBtn = byId("btn-account-toggle-status");
  saveBtn.hidden = !canManage;
  toggleBtn.hidden = !canManage;

  const active = isAccountActive(account);
  toggleBtn.textContent = active ? "Deactivate account" : "Activate account";
  toggleBtn.className = "btn " + (active ? "btn--danger-outline" : "btn--outline");

  openDialog("account-modal");
}

function initAdminAccounts() {
  byId("aa-search").addEventListener("input", renderAdminAccounts);
  byId("aa-role-filter").addEventListener("change", renderAdminAccounts);
  byId("aa-status-filter").addEventListener("change", renderAdminAccounts);

  byId("admin-accounts-body").addEventListener("click", function (event) {
    const btn = event.target.closest('[data-action="view"]');
    if (!btn) return;
    const row = btn.closest("[data-account-id]");
    if (row) openAccountModal(row.dataset.accountId);
  });

  byId("am-orders").addEventListener("click", function (event) {
    const btn = event.target.closest('[data-role="open"]');
    if (!btn || !btn.dataset.orderId) return;
    closeDialog("account-modal");
    openOrderModal(btn.dataset.orderId);
  });

  byId("btn-account-save-role").addEventListener("click", async function () {
    if (!activeAccountModalId) return;
    const account = getAccountById(activeAccountModalId);
    if (!account) { closeDialog("account-modal"); return; }

    const nextRole = byId("am-role").value;
    if (getAccountRole(account) === nextRole) {
      showToast("That account already has the " + getRoleLabel(nextRole) + " role.", "info");
      return;
    }

    const yes = await confirmAction({
      title: "Change account role?",
      message: "Change \"" + account.username + "\" from " + getRoleLabel(getAccountRole(account)) + " to " + getRoleLabel(nextRole) + "?",
      confirmLabel: "Change role",
      danger: false
    });
    if (!yes) return;

    const result = changeAccountRole(activeAccountModalId, nextRole);
    if (!result.ok) {
      setFormError("am-error", result.error);
      return;
    }
    showToast("Updated role for " + account.username + " to " + getRoleLabel(nextRole) + ".", "success");
    openAccountModal(activeAccountModalId);
    renderAdminAccounts();
  });

  byId("btn-account-toggle-status").addEventListener("click", async function () {
    if (!activeAccountModalId) return;
    const account = getAccountById(activeAccountModalId);
    if (!account) { closeDialog("account-modal"); return; }

    const makeActive = !isAccountActive(account);
    const yes = await confirmAction({
      title: makeActive ? "Activate account?" : "Deactivate account?",
      message: makeActive
        ? "Allow \"" + account.username + "\" to log in again?"
        : "Prevent \"" + account.username + "\" from logging in? Existing order records will be preserved.",
      confirmLabel: makeActive ? "Activate account" : "Deactivate account",
      danger: !makeActive
    });
    if (!yes) return;

    const result = changeAccountStatus(activeAccountModalId, makeActive);
    if (!result.ok) {
      setFormError("am-error", result.error);
      return;
    }
    showToast(
      account.username + (makeActive ? " is now active." : " has been deactivated."),
      makeActive ? "success" : "info"
    );
    openAccountModal(activeAccountModalId);
    renderAdminAccounts();
  });
}


/* ==========================================================================
   21. APPLICATION STARTUP
   ========================================================================== */
async function startApp() {
  ensureSeeded();
  const catalogLoaded = await syncProductsFromAssetStore();
  await restoreAssetsFolderHandle();
  initInterface();
  initCommerce();
  initAdminProducts();
  initImportExport();
  initAdminAccounts();
  startRouter();
  if (!catalogLoaded) {
    showToast("Could not load the product catalog. Open the site through a web server and make sure assets/store/products.json is available.", "error");
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", startApp);
} else {
  startApp();
}

/* ======================= END OF PART 4 OF 4 ======================= */