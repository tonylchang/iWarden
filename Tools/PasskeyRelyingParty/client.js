// Test-site WebAuthn glue, served only on localhost; never bundled in iWarden.
const status = document.querySelector('#status');
const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const encode = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function options(kind) {
  const response = await fetch('/options/' + kind);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}
async function finish(data) {
  const response = await fetch('/finish', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
  const result = await response.json();
  if (!response.ok || !result.verified) throw new Error('Verification rejected');
  status.textContent = 'Verified: ' + result.kind + '. Record the actual provider used for this test.';
}
async function ceremony(kind) {
  try {
    const request = await options(kind);
    status.textContent = 'Waiting for the system. Choose iWarden Acceptance.';
    let credential;
    if (kind === 'register') {
      credential = await navigator.credentials.create({publicKey:{
        challenge:decode(request.challenge), rp:{id:'localhost',name:'iWarden Generated Test'},
        user:{id:decode(request.userHandle),name:request.user,displayName:'Generated Fixture'},
        pubKeyCredParams:[{type:'public-key',alg:-7}], timeout:60000, attestation:'none',
        authenticatorSelection:{residentKey:'required',userVerification:'required'}
      }});
    } else {
      credential = await navigator.credentials.get({publicKey:{
        challenge:decode(request.challenge),rpId:'localhost',timeout:60000,userVerification:'required',
        allowCredentials:[{type:'public-key',id:decode(request.credentialID)}]
      }});
    }
    const response = credential.response;
    const data = {challenge:request.challenge,id:encode(credential.rawId),clientDataJSON:encode(response.clientDataJSON)};
    for (const key of ['attestationObject','authenticatorData','signature','userHandle']) {
      if (response[key]) data[key] = encode(response[key]);
    }
    await finish(data);
  } catch (error) {
    status.textContent = 'Test did not complete: ' + error.name + '. No successful ceremony is recorded.';
  }
}
for (const kind of ['register','assert','transferred']) document.querySelector('#'+kind).onclick = () => ceremony(kind);
document.querySelector('#login').onsubmit = async event => {
  event.preventDefault();
  try {
    const request = await options('login');
    await finish({challenge:request.challenge,username:document.querySelector('#username').value,
      password:document.querySelector('#password').value});
  } catch (_) { status.textContent = 'Generated password check did not pass.'; }
};
