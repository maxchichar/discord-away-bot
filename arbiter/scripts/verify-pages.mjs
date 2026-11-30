// Walk the admin verifier from genesis. A count bounds the walk at a checkpoint for AC-12.7.
export async function verifyPages(call, token, count = Infinity) {
  let after = null, verified = 0;
  do {
    const params = new URLSearchParams({ full: "1", limit: String(Math.min(1000, count - verified)) });
    if (after) params.set("after", after);
    const page = await call("GET", `/v1/audit/verify?${params}`, { token });
    if (!page.data.ok) return page;
    verified = page.data.to.count;
    if (page.data.done || verified === count) return page;
    after = page.data.next;
    if (!after || !page.data.checked) throw new Error("Audit cursor failed to advance.");
  } while (after);
}
