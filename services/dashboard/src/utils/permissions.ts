import { AuthPrincipal } from '../types';

export function hasScope(user: AuthPrincipal | null | undefined, scope: string): boolean {
  const scopes = user?.scopes || [];
  if (scopes.includes('*') || scopes.includes(scope)) {
    return true;
  }
  for (const s of scopes) {
    if (s.endsWith(':*') && scope.startsWith(s.slice(0, -1))) {
      return true;
    }
  }
  return false;
}

export function isAdmin(user: AuthPrincipal | null | undefined): boolean {
  return Boolean(user && (user.role === 'admin' || (user.scopes || []).includes('*')));
}
