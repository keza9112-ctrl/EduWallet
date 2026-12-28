import { Container, getContainer } from "@cloudflare/containers";

// Worker secrets / vars that are handed to the Flask app as environment variables.
// Set them with:  npx wrangler secret put <NAME>
const PASS_THROUGH = [
  "DATABASE_URL",                    // Postgres connection string (required)
  "EDUWALLET_SECRET",                // long random string (required)
  "EDUWALLET_SUPERADMIN_PASSWORD",   // first superadmin password (required on first start)
  "EDUWALLET_BACKUP_TOKEN",
  "EDUWALLET_REQUIRE_CONTACT_VERIFY",
  "EDUWALLET_DEV_SHOW_OTP",
  "EDUWALLET_SMS_PROVIDER",
  "EDUWALLET_AT_USERNAME",
  "EDUWALLET_AT_API_KEY",
  "EDUWALLET_AT_ENV",
  "EDUWALLET_AT_SENDER_ID",
  "EDUWALLET_SMTP_HOST",
  "EDUWALLET_SMTP_PORT",
  "EDUWALLET_SMTP_USER",
  "EDUWALLET_SMTP_PASSWORD",
  "EDUWALLET_SMTP_FROM",
  "EDUWALLET_GATEWAY",
  "CLOUDINARY_CLOUD_NAME",
  "CLOUDINARY_API_KEY",
  "CLOUDINARY_API_SECRET",
  "CLOUDINARY_FOLDER",
];

export class EduWalletContainer extends Container {
  defaultPort = 8080;   // gunicorn port inside the container
  sleepAfter = "30m";   // stop the container after 30 idle minutes (first request wakes it)

  constructor(ctx, env) {
    super(ctx, env);
    const vars = { EDUWALLET_HTTPS: "1", EDUWALLET_REQUIRE_PG: "1" };
    for (const key of PASS_THROUGH) {
      if (env[key] !== undefined && env[key] !== "") vars[key] = String(env[key]);
    }
    this.envVars = vars;
  }
}

export default {
  async fetch(request, env) {
    // One shared instance: all data lives in Postgres, not in the container.
    return getContainer(env.EDUWALLET, "main").fetch(request);
  },
};
