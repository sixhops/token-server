import "dotenv/config";

const JWT_SECRET = process.env.JWT_SECRET;
const MIN_SECRET_LENGTH = 32;

if (!JWT_SECRET || typeof JWT_SECRET !== "string" || JWT_SECRET.length < MIN_SECRET_LENGTH) {
  console.error(
    "Fatal: JWT_SECRET must be set and at least 32 characters. Set it in .env or the environment."
  );
  process.exit(1);
}

const secret = JWT_SECRET as string;

export function getJWTSecret(): string {
  return secret;
}

export function getMongoURI(): string {
  return process.env.MONGODB_URI || "mongodb://localhost/jwtAuth";
}
