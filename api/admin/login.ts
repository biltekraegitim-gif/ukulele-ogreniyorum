import handler from '../[...path].js';

// Keep the production login endpoint explicit so Vercel routes POST requests to
// the Neon-backed handler even when catch-all route matching is unavailable.
export default handler;
