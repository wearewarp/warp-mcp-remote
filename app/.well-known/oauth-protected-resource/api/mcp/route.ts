// RFC 9728 path form for the /api/mcp endpoint. Clients that get no
// resource_metadata pointer try this address before the root one.
export { GET } from "../../route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
