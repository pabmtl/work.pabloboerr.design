const { pbkdf2Sync, randomBytes } = require("node:crypto");

const password = process.env.PORTFOLIO_PASSWORD;

if (!password) {
  console.error("Set PORTFOLIO_PASSWORD in your shell before running this command.");
  console.error("Example: read -s PORTFOLIO_PASSWORD; export PORTFOLIO_PASSWORD; npm run hash-password; unset PORTFOLIO_PASSWORD");
  process.exit(1);
}

if (password.length < 12) {
  console.error("Use a shared password of at least 12 characters.");
  process.exit(1);
}

const iterations = 310000;
const salt = randomBytes(16);
const hash = pbkdf2Sync(password, salt, iterations, 32, "sha256").toString("base64url");

console.log(`pbkdf2$sha256$${iterations}$${salt.toString("base64url")}$${hash}`);
