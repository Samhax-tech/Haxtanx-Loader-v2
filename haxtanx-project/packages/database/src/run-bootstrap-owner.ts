import { loadEnv, validateDatabaseConfig } from '@haxtanx/config';
import { createLogger, redactUrlCredentials } from '@haxtanx/logger';
import { bootstrapFullOwner } from './bootstrapOwner.js';
import { closeDatabasePool, createDatabasePool, createDb } from './client.js';

interface ParsedCliArgs {
  email?: string;
  confirmBootstrap: boolean;
  allowUnverifiedEmail: boolean;
  pendingWhatsAppIdentity?: string;
}

function parseCliArgs(argv: string[]): ParsedCliArgs {
  const parsed: ParsedCliArgs = {
    confirmBootstrap: false,
    allowUnverifiedEmail: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--confirm-bootstrap') {
      parsed.confirmBootstrap = true;
    } else if (arg === '--allow-unverified-email') {
      parsed.allowUnverifiedEmail = true;
    } else if (arg === '--email') {
      parsed.email = argv[i + 1];
      i += 1;
    } else if (arg?.startsWith('--email=')) {
      parsed.email = arg.slice('--email='.length);
    } else if (arg === '--pending-whatsapp-identity') {
      parsed.pendingWhatsAppIdentity = argv[i + 1];
      i += 1;
    } else if (arg?.startsWith('--pending-whatsapp-identity=')) {
      parsed.pendingWhatsAppIdentity = arg.slice('--pending-whatsapp-identity='.length);
    }
  }

  return parsed;
}

async function main(): Promise<void> {
  loadEnv();
  const args = parseCliArgs(process.argv.slice(2));
  if (!args.email) {
    throw new Error(
      'Usage: pnpm owner:bootstrap -- --email <user@example.com> --confirm-bootstrap [--pending-whatsapp-identity <jid>] [--allow-unverified-email]'
    );
  }

  const config = validateDatabaseConfig();
  const logger = createLogger({
    service: 'owner-bootstrap',
    level: config.LOG_LEVEL,
    environment: config.NODE_ENV
  });

  logger.info(
    { databaseUrl: redactUrlCredentials(config.DATABASE_URL) },
    'Starting Full Owner bootstrap procedure'
  );

  const pool = createDatabasePool({
    connectionString: config.DATABASE_URL,
    maxConnections: 2
  });

  try {
    const db = createDb(pool);
    const result = await bootstrapFullOwner(db, {
      targetEmail: args.email,
      confirmBootstrap: args.confirmBootstrap,
      allowUnverifiedEmail: args.allowUnverifiedEmail,
      pendingWhatsAppIdentity: args.pendingWhatsAppIdentity
    });

    logger.info(
      {
        userId: result.userId,
        roleCode: result.roleCode,
        whatsappIdentityVerified: result.whatsappIdentityVerified
      },
      'Full Owner role bootstrapped and audited successfully'
    );
  } finally {
    await closeDatabasePool(pool);
  }
}

main().catch((error: unknown) => {
  console.error('Full Owner bootstrap failed:', error instanceof Error ? error.message : error);
  process.exit(1);
});
