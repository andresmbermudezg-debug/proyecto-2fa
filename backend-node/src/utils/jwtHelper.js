import jwt from 'jsonwebtoken';

const getSecrets = () => {
  const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET;
  const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;

  if (!ACCESS_SECRET || !REFRESH_SECRET) {
    throw new Error('JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be defined');
  }

  return { ACCESS_SECRET, REFRESH_SECRET };
};

export const generateTokens = (payload) => {
  const { ACCESS_SECRET, REFRESH_SECRET } = getSecrets();

  return {
    accessToken: jwt.sign(payload, ACCESS_SECRET, {
      expiresIn: '15m',
      issuer:    'mi-app-2fa'
    }),
    refreshToken: jwt.sign({ sub: payload.sub }, REFRESH_SECRET, {
      expiresIn: '7d'
    })
  };
};

export const verifyAccess = (t) => {
  const { ACCESS_SECRET } = getSecrets();
  return jwt.verify(t, ACCESS_SECRET);
};

export const verifyRefresh = (t) => {
  const { REFRESH_SECRET } = getSecrets();
  return jwt.verify(t, REFRESH_SECRET);
};