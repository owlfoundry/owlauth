import { hostedLoginCopy } from "../../shared/i18n/hosted-login-copy";
import type { en } from "./en";

export const copy = {
  ...hostedLoginCopy.de,
  logoutContinuing: "Abmeldung läuft …",
  logoutContinuingHelp: "Sie kehren gleich zur App zurück.",
  secondExistingAccount: "Zweites Konto",
  proofsRequired: "Verifizieren Sie die oben aufgeführten Konten, bevor Sie fortfahren.",
  emailMethodFixedLogin:
    "Um eine andere Methode zu verwenden, kehren Sie zur App zurück und starten Sie eine neue Anmeldung.",
  emailMethodFixedMutation:
    "Bitten Sie die Person, von der diese Anfrage stammt, um einen neuen Bestätigungslink, wenn Sie eine andere Methode verwenden möchten.",
  documentTitle: "Gehostete Authentifizierung von OwlAuth",
  unavailableTitle: "Die Authentifizierung ist vorübergehend nicht verfügbar",
  unavailableHelp: "Kehren Sie zur App zurück und versuchen Sie es gleich noch einmal.",
  failedTitle: "Diese Anfrage konnte nicht abgeschlossen werden",
  failedHelp:
    "Kehren Sie zur App zurück, um neu zu beginnen, oder bitten Sie die Person, die Ihnen den Link geschickt hat, um einen neuen Link.",
  invalidTitle: "Diese Anfrage konnte nicht geöffnet werden",
  invalidHelp:
    "Kehren Sie zur App zurück oder bitten Sie die Person, die Ihnen den Link geschickt hat, um einen neuen Link.",
  hostedTitle: "Gehostete Authentifizierung",
  hostedHelp: "Öffnen Sie einen Anmelde- oder Bestätigungslink aus Ihrer App, um fortzufahren.",
  invalidEmail: "Geben Sie eine gültige E-Mail-Adresse ein.",
  emailConflict:
    "Es kann noch keine weitere E-Mail gesendet werden. Versuchen Sie es später erneut oder starten Sie eine neue Anfrage.",
  sendEmailError: "Die E-Mail konnte nicht gesendet werden. Versuchen Sie es erneut.",
  invalidCode: "Geben Sie den sechsstelligen Bestätigungscode ein.",
  codeExpired:
    "Der Code ist ungültig oder abgelaufen. Prüfen Sie ihn oder fordern Sie einen neuen Code an.",
  verifyCodeError: "Der Code konnte nicht überprüft werden. Versuchen Sie es erneut.",
  resendWait: " in {seconds} s",
  back: "Zurück",
  verifyEmail: "Per E-Mail bestätigen",
  enterEmailForCode:
    "Geben Sie Ihre E-Mail-Adresse ein, um einen einmalig verwendbaren Bestätigungscode zu erhalten.",
  enterEmailForLink:
    "Geben Sie Ihre E-Mail-Adresse ein. Wir senden Ihnen einen Link, über den Sie fortfahren können.",
  emailAddress: "E-Mail-Adresse",
  chooseProof: "Wie möchten Sie Ihre E-Mail-Adresse bestätigen?",
  verificationCode: "Bestätigungscode",
  signInLink: "Anmeldelink",
  verificationLink: "Bestätigungslink",
  sendVerificationCode: "Bestätigungscode senden",
  sendSignInLink: "Anmeldelink senden",
  sendVerificationLink: "Bestätigungslink senden",
  enterCode: "Geben Sie Ihren Bestätigungscode ein",
  checkEmail: "Prüfen Sie Ihren Posteingang",
  checkEmailForCode: "Den Einmalcode finden Sie im Posteingang von {email}.",
  checkEmailForLink: "Den Link zum Fortfahren finden Sie im Posteingang von {email}.",
  expiresAt: "Gültig bis {time}.",
  verifyCode: "Code überprüfen",
  resendCode: "Neuen Code senden",
  resendLink: "Neuen Link senden",
  changeEmail: "Andere E-Mail-Adresse verwenden",
  switchToCode: "Stattdessen einen Bestätigungscode verwenden",
  switchToCodeLogin:
    "Für diese Anfrage wird ein Link per E-Mail verwendet. Kehren Sie zur App zurück und starten Sie eine neue Anmeldung, um einen Code auszuwählen.",
  switchToCodeMutation:
    "Für diese Anfrage wird ein Link per E-Mail verwendet. Bitten Sie die Person, von der die Anfrage stammt, um eine neue Verifizierungsanfrage, damit Sie einen Code auswählen können.",
  logoutExpiredTitle: "Diese Abmeldeanfrage ist nicht mehr gültig",
  logoutExpiredHelp: "Kehren Sie zur App zurück und starten Sie eine neue Abmeldeanfrage.",
  logoutCancelled: "Abmeldung abgebrochen",
  logoutCancelledHelp:
    "Ihre Browsersitzung ist unverändert. Sie können diese Seite schließen und zur App zurückkehren.",
  signOutOf: "Von {project} abmelden",
  logoutDescription: "Dadurch wird Ihre Browsersitzung für dieses Projekt beendet.",
  logoutExpiredError: "Diese Abmeldeanfrage ist nicht mehr gültig.",
  confirmLogoutError:
    "Die Abmeldung konnte nicht bestätigt werden. Versuchen Sie es erneut oder kehren Sie zur App zurück.",
  signOut: "Abmelden",
  incompleteLink: "Dieser Link in der E-Mail ist unvollständig",
  incompleteLinkHelp:
    "Öffnen Sie den Link aus der neuesten E-Mail erneut. Wenn er weiterhin nicht funktioniert, kehren Sie zur ursprünglichen Seite zurück und fordern Sie einen neuen Link an.",
  confirmEmailVerification: "Überprüfung der E-Mail-Adresse bestätigen",
  confirmEmailSignIn: "Anmeldung per E-Mail bestätigen",
  confirmMutationHelp:
    "Bestätigen Sie die Verifizierungsanfrage über den Link, den Sie geöffnet haben.",
  confirmSignInHelp: "Setzen Sie die Anmeldung über den Link fort, den Sie geöffnet haben.",
  linkExpired:
    "Dieser Link ist ungültig oder abgelaufen. Öffnen Sie die neueste E-Mail oder fordern Sie einen neuen Link an.",
  confirmLinkError:
    "Dieser Link konnte nicht bestätigt werden. Öffnen Sie den Link aus der neuesten E-Mail erneut.",
  confirmAddress: "E-Mail-Adresse bestätigen",
  continueSignIn: "Anmeldung fortsetzen",
  linkIdentity: "Identität verknüpfen",
  unlinkIdentity: "Identitätsverknüpfung aufheben",
  mergeAccounts: "Konten zusammenführen",
  proofNumber: "Verifizierung {number}",
  existingIdentity: "Vorhandene Identität",
  newIdentity: "Neue Identität",
  verificationProviderError:
    "Der Dienst dieses Verifizierungsanbieters konnte nicht geöffnet werden. Versuchen Sie es erneut oder wählen Sie eine andere Methode.",
  verifyWithProvider: "Mit {provider} verifizieren",
  noVerificationMethods:
    "Es sind keine Verifizierungsmethoden verfügbar. Bitten Sie die Person, von der diese Anfrage stammt, um Hilfe.",
  verificationComplete: "Verifizierung abgeschlossen",
  verificationCompleteHelp:
    "Die Person, von der diese Anfrage stammt, kann die Änderung jetzt abschließen. Wem die Identität gehört, hat sich noch nicht geändert.",
  identityCancelled: "Anfrage zur Identitätsänderung abgebrochen",
  identityFinalized: "Anfrage zur Identitätsänderung bereits abgeschlossen",
  identityRecovery:
    "Wenn Sie Ihre Identität noch verifizieren müssen, bitten Sie die Person, von der die Anfrage stammt, um einen neuen Link.",
  identityVerificationHelp:
    "Verifizieren Sie die unten aufgeführten Identitäten, damit die für das Projekt zuständige Person die Änderung abschließen kann.",
  confirmProofError:
    "Diese Verifizierungen konnten nicht bestätigt werden. Versuchen Sie es erneut oder bitten Sie die Person, von der die Anfrage stammt, um Hilfe.",
  confirmProof: "Verifizierung abschließen",
  signInExpired: "Anmeldeanfrage abgelaufen",
  signInEnded: "Diese Anmeldeanfrage wurde beendet",
  signInRecovery:
    "Wenn Sie weiterhin Zugriff benötigen, kehren Sie zur App zurück und starten Sie eine neue Anmeldung.",
  continuingSignIn: "Anmeldung wird fortgesetzt",
  continuingHelp:
    "Wenn Sie nicht weitergeleitet werden, kehren Sie zur App zurück und starten Sie eine neue Anmeldung.",
  noSignInMethods: "Keine Anmeldemethoden verfügbar",
  noSignInMethodsHelp:
    "Kehren Sie zur App zurück oder bitten Sie die für das Projekt zuständige Person um Hilfe bei der Anmeldung.",
  quickContinue: "Sie sind bereits angemeldet",
  chooseSignIn: "Wählen Sie, wie Sie fortfahren möchten.",
  signInProviderError:
    "Der Dienst dieses Anmeldeanbieters konnte nicht geöffnet werden. Versuchen Sie es erneut oder wählen Sie eine andere Methode.",
  continueWithProvider: "Mit {provider} fortfahren",
  lastUsed: "Zuletzt verwendet",
  or: "oder",
  reuseSessionError:
    "Ihre bestehende Sitzung konnte nicht verwendet werden. Versuchen Sie es erneut oder wählen Sie eine andere Methode.",
  reuseSession: "Mit bestehender Sitzung fortfahren",
  requestInvalid:
    "Die Anfrage wurde nicht angenommen. Prüfen Sie Ihre Eingaben und versuchen Sie es erneut.",
  requestUnauthorized:
    "Diese Anfrage ist nicht mehr autorisiert. Kehren Sie zur App zurück, um neu zu beginnen.",
  requestForbidden: "Diese Aktion ist für Ihre Anfrage nicht verfügbar.",
  requestNotFound:
    "Diese Anfrage ist nicht mehr verfügbar. Kehren Sie zur App zurück, um neu zu beginnen.",
  requestConflict:
    "Diese Anfrage hat sich geändert. Kehren Sie zur App zurück, um neu zu beginnen.",
  requestUnavailable:
    "Der Dienst ist vorübergehend nicht verfügbar. Versuchen Sie es gleich noch einmal.",
  providerContinuing: "Weiterleitung zu {provider} …",
  providerUnavailable: "Diese Anmeldemethode ist nicht mehr verfügbar.",
  providerRestart: "Kehren Sie zur App zurück und starten Sie eine neue Anmeldung.",
  providerContinuationFailed: "Die Weiterleitung zu {provider} ist fehlgeschlagen.",
} satisfies Record<keyof typeof en, string>;
