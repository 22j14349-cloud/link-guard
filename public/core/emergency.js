// "I already clicked it": a short, ordered action plan based on what the person did on the page.
// Saudi reporting channels are verified against official sources (see README); other steps are universal.

export const EXPOSURES = ['nothing', 'password', 'card', 'otp', 'idNumber', 'download'];

/**
 * @param {Iterable<string>} done  what the person did: subset of EXPOSURES
 * @returns {string[]} ordered i18n keys of steps
 */
export function emergencyPlan(done) {
  const d = new Set(done);
  const steps = ['em_close'];
  const money = d.has('card') || d.has('otp');
  if (money) steps.push('em_bankCall', 'em_bankFreeze', 'em_bankReport');
  if (d.has('download')) steps.push('em_dlOffline', 'em_dlRemove', 'em_dlScan');
  if (d.has('password') || d.has('download')) steps.push('em_pwChange', 'em_pw2fa', 'em_pwSessions');
  if (d.has('otp')) steps.push('em_otpService');
  if (d.has('idNumber')) steps.push('em_idWatch');
  if (d.has('nothing') && d.size === 1) steps.push('em_nothingOk');
  steps.push('em_reportSms', 'em_reportLink');
  if (money || d.has('idNumber') || d.has('download')) steps.push('em_reportPolice');
  if (money) steps.push('em_samaEscalate');
  steps.push('em_neverShare');
  return steps;
}
