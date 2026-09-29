/**
 * Prisma configuration file — required by Prisma 7+
 * The datasource URL is now defined here instead of in schema.prisma.
 *
 * Bun auto-loads .env files, so DATABASE_URL will be available from the
 * .env file without needing to import dotenv explicitly.
 */
import { defineConfig, env } from 'prisma/config';

export default defineConfig({
  schema: './prisma/schema.prisma',
  migrations: {
    path: './prisma/migrations',
  },
  datasource: {
    url: env('DATABASE_URL'),
  },
});
