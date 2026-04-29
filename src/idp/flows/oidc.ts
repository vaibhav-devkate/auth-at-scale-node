import type { User } from '../../shared/types.js';
import { InvalidCredentialsError } from '../../shared/errors.js';

// In production: replace with a real database and bcrypt.compare()
const USERS: User[] = [
  {
    id: 'usr_001',
    email: 'alice@example.com',
    passwordHash: 'password123',
    name: 'Alice Admin',
    roles: ['admin'],
    department: 'engineering',
    clearance: 5,
    active: true,
  },
  {
    id: 'usr_002',
    email: 'bob@example.com',
    passwordHash: 'password123',
    name: 'Bob Editor',
    roles: ['editor'],
    department: 'marketing',
    clearance: 3,
    active: true,
  },
  {
    id: 'usr_003',
    email: 'carol@example.com',
    passwordHash: 'password123',
    name: 'Carol Viewer',
    roles: ['viewer'],
    department: 'sales',
    clearance: 1,
    active: true,
  },
  {
    id: 'usr_004',
    email: 'dave@example.com',
    passwordHash: 'password123',
    name: 'Dave DevOps',
    roles: ['editor', 'viewer'],
    department: 'engineering',
    clearance: 4,
    active: true,
  },
];

export async function authenticateUser(email: string, password: string): Promise<User> {
  // Constant-time comparison in production to prevent timing attacks
  const user = USERS.find((u) => u.email === email);

  if (!user || !user.active) {
    throw new InvalidCredentialsError();
  }

  // Production: await bcrypt.compare(password, user.passwordHash)
  const passwordValid = password === user.passwordHash;
  if (!passwordValid) {
    throw new InvalidCredentialsError();
  }

  return user;
}

export function findUserById(id: string): User | undefined {
  return USERS.find((u) => u.id === id && u.active);
}

export function findUserByEmail(email: string): User | undefined {
  return USERS.find((u) => u.email === email && u.active);
}
