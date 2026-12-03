const approval = JSON.parse(document.getElementById("approval").textContent);
let busy = false;

async function approve() {
  if (busy) return;
  busy = true;
  clearStatus();
  setBusy("Opening passkey prompt…");
  try {
    setStage("prompt");
    const credential = await navigator.credentials.get({
      publicKey: decodePublicKey(structuredClone(approval.options)),
    });
    if (!credential)
      throw new DOMException("No credential returned", "NotAllowedError");
    setStage("finish");
    setBusy("Signing…");
    const response = await postJson("/group-approval/finish/a3", {
      request_id: approval.request_id,
      credential: credToJson(credential),
    });
    if (!response.ok) throw await responseError(response);
    location.reload();
    return;
  } catch (error) {
    showFailure(error);
    setReady("Approve with passkey");
  } finally {
    busy = false;
  }
}

document.getElementById("go").addEventListener("click", approve);
