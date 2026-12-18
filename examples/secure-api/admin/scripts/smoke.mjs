// Optional browser smoke test for the embedded admin template.
//
// Start the example first (`cargo run -p sefir-example-secure-api`), then:
//   npm run smoke
//
// Set CHROME_PATH if Chrome/Chromium is not at the default path, and
// SEFIR_ADMIN_URL if the example is not listening on 127.0.0.1:3000.
import { chromium } from "playwright-core";

const baseUrl = process.env.SEFIR_ADMIN_URL ?? "http://127.0.0.1:3000/admin";
const executablePath =
  process.env.CHROME_PATH ?? "/usr/bin/google-chrome";

const browser = await chromium.launch({
  executablePath,
  args: ["--no-sandbox", "--disable-gpu"],
});

try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (
      message.type() === "error" &&
      !message.text().includes("401 (Unauthorized)") &&
      !message.text().includes("403 (Forbidden)")
    ) {
      errors.push(`console: ${message.text()}`);
    }
  });

  await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.waitForSelector("text=Sign in to continue");

  await page.getByRole("button", { name: "Use demo" }).click();
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForSelector("text=Recent activity", { timeout: 10_000 });

  // Locale toggle: Turkish then back to English.
  await page.getByRole("button", { name: /Switch language/ }).click();
  await page.waitForSelector("text=Son etkinlik", { timeout: 10_000 });
  await page.getByRole("button", { name: /Dili değiştir/ }).click();
  await page.waitForSelector("text=Recent activity", { timeout: 10_000 });

  // Admin user CRUD through the Users page dialogs and re-auth confirm flow.
  await page.getByRole("button", { name: "Users", exact: true }).first().click();
  await page.getByRole("button", { name: "Create user" }).first().click();
  const createdUser = `smoke-${Date.now().toString().slice(-8)}`;
  await page.locator("#user-username").fill(createdUser);
  await page.locator("#user-password").fill("temporary-password");
  await page.getByRole("dialog").getByRole("button", { name: "Create user" }).click();
  await page.waitForSelector("text=Confirm it's you", { timeout: 10_000 });
  await page.locator("#reauth-password").fill("admin-demo-password");
  await page.getByRole("button", { name: "Confirm", exact: true }).click();
  await page.waitForSelector(`text=${createdUser}`, { timeout: 10_000 });
  const userRow = page.locator("tr", { hasText: createdUser });
  await userRow.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("button", { name: "Delete user", exact: true }).click();
  await page.waitForSelector(`text=${createdUser}`, { state: "detached", timeout: 10_000 });

  for (const label of ["Users", "Sessions", "Refresh tokens", "Audit log"]) {
    await page.getByRole("button", { name: label, exact: true }).first().click();
    await page.waitForTimeout(300);
  }

  // Create and revoke an API key through the dialog flow.
  await page.getByRole("button", { name: "API keys", exact: true }).first().click();
  await page.getByRole("button", { name: "Create API key" }).first().click();
  const subject = `smoke-${Date.now()}`;
  await page.locator("#key-subject").fill(subject);
  await page.locator("input[type=checkbox]").first().check();
  await page.locator("#key-scopes").fill("todos:read");
  await page.getByRole("button", { name: "Create key", exact: true }).click();
  // Recent re-authentication was completed during the user CRUD flow above.
  await page.waitForSelector("text=API key created", { timeout: 10_000 });
  const rawKey = await page.locator("code").first().textContent();
  if (!rawKey?.startsWith("sfk_")) {
    throw new Error(`unexpected API key value: ${rawKey}`);
  }
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await page.waitForSelector(`text=${subject}`);

  const row = page.locator("tr", { hasText: subject });
  await row.getByRole("button", { name: "Revoke" }).click();
  await page.getByRole("button", { name: "Revoke key", exact: true }).click();
  await page.waitForSelector("text=API key revoked", { timeout: 10_000 });

  // Filter the audit log.
  await page.getByRole("button", { name: "Audit log", exact: true }).first().click();
  await page.locator("#audit-action").selectOption("api_key_created");
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await page.waitForTimeout(500);
  const auditText = await page.locator("main").innerText();
  if (!auditText.includes("Api Key Created") || !auditText.includes("user-admin")) {
    throw new Error("audit filter did not show the expected event");
  }

  // Theme toggle and responsive layout.
  await page.getByRole("button", { name: "Switch to dark theme" }).click();
  await page.getByRole("button", { name: "Overview", exact: true }).first().click();
  await page.waitForTimeout(300);
  await page.getByRole("button", { name: "Switch to light theme" }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("button", { name: "API keys", exact: true }).click();
  await page.waitForTimeout(300);
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForSelector("text=Sign in to continue");

  if (errors.length > 0) {
    throw new Error(`browser errors:\n${errors.join("\n")}`);
  }
  console.log(`Admin smoke test passed (created and revoked ${subject}).`);
} finally {
  await browser.close();
}
