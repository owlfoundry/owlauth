import { hostedLoginCopy } from "../../shared/i18n/hosted-login-copy";
import type { en } from "./en";

export const copy = {
  ...hostedLoginCopy.es,
  logoutContinuing: "Cerrando sesión…",
  logoutContinuingHelp: "En breve volverás a la aplicación.",
  secondExistingAccount: "Segunda cuenta",
  proofsRequired: "Verifica cada una de las cuentas de arriba antes de continuar.",
  emailMethodFixedLogin: "Para usar otro método, vuelve a la aplicación e inicia sesión de nuevo.",
  emailMethodFixedMutation:
    "Para usar otro método, pide un nuevo enlace de verificación a la persona que envió esta solicitud.",
  documentTitle: "Autenticación alojada de OwlAuth",
  unavailableTitle: "La autenticación no está disponible temporalmente",
  unavailableHelp: "Vuelve a la aplicación e inténtalo de nuevo en unos instantes.",
  failedTitle: "No se pudo completar esta solicitud",
  failedHelp:
    "Vuelve a la aplicación para empezar de nuevo o pide otro enlace a la persona que lo envió.",
  invalidTitle: "No se pudo abrir esta solicitud",
  invalidHelp: "Vuelve a la aplicación o pide otro enlace a la persona que lo envió.",
  hostedTitle: "Autenticación alojada",
  hostedHelp:
    "Para continuar, abre un enlace de inicio de sesión o de verificación desde tu aplicación.",
  invalidEmail: "Introduce una dirección de correo electrónico válida.",
  emailConflict:
    "Aún no se puede enviar otro correo. Inténtalo más tarde o inicia una nueva solicitud.",
  sendEmailError: "No pudimos enviar el correo. Inténtalo de nuevo.",
  invalidCode: "Introduce el código de verificación de seis dígitos.",
  codeExpired: "El código no es válido o ha caducado. Compruébalo o solicita uno nuevo.",
  verifyCodeError: "No pudimos verificar el código. Inténtalo de nuevo.",
  resendWait: " en {seconds} s",
  back: "Volver",
  verifyEmail: "Verificar por correo electrónico",
  enterEmailForCode:
    "Introduce tu dirección de correo electrónico para recibir un código de verificación de un solo uso.",
  enterEmailForLink:
    "Introduce tu dirección de correo electrónico y te enviaremos un enlace para continuar.",
  emailAddress: "Dirección de correo electrónico",
  chooseProof: "¿Cómo quieres verificar tu correo electrónico?",
  verificationCode: "Código de verificación",
  signInLink: "Enlace de inicio de sesión",
  verificationLink: "Enlace de verificación",
  sendVerificationCode: "Enviar código de verificación",
  sendSignInLink: "Enviar enlace de inicio de sesión",
  sendVerificationLink: "Enviar enlace de verificación",
  enterCode: "Introduce tu código de verificación",
  checkEmail: "Revisa tu correo electrónico",
  checkEmailForCode: "Busca el código de un solo uso en la bandeja de entrada de {email}.",
  checkEmailForLink: "Busca el enlace para continuar en la bandeja de entrada de {email}.",
  expiresAt: "Caduca el {time}.",
  verifyCode: "Verificar código",
  resendCode: "Enviar un nuevo código",
  resendLink: "Enviar un nuevo enlace",
  changeEmail: "Usar otro correo electrónico",
  switchToCode: "Usar un código de verificación",
  switchToCodeLogin:
    "Esta solicitud usa un enlace por correo electrónico. Vuelve a la aplicación e inicia sesión de nuevo para elegir un código.",
  switchToCodeMutation:
    "Esta solicitud usa un enlace por correo electrónico. Para elegir un código, pídele a quien la envió que inicie una nueva solicitud de verificación.",
  logoutExpiredTitle: "Esta solicitud de cierre de sesión ya no es válida",
  logoutExpiredHelp: "Vuelve a la aplicación e inicia una nueva solicitud de cierre de sesión.",
  logoutCancelled: "Cierre de sesión cancelado",
  logoutCancelledHelp:
    "La sesión de tu navegador no ha cambiado. Puedes cerrar esta página y volver a la aplicación.",
  signOutOf: "Cerrar sesión en {project}",
  logoutDescription: "Esto cierra la sesión de este proyecto en tu navegador.",
  logoutExpiredError: "Esta solicitud de cierre de sesión ya no es válida.",
  confirmLogoutError:
    "No pudimos confirmar el cierre de sesión. Inténtalo de nuevo o vuelve a la aplicación.",
  signOut: "Cerrar sesión",
  incompleteLink: "Este enlace de correo electrónico está incompleto",
  incompleteLinkHelp:
    "Vuelve a abrir el enlace del último correo. Si sigue sin funcionar, vuelve a la página original y solicita un nuevo enlace.",
  confirmEmailVerification: "Confirmar la verificación del correo electrónico",
  confirmEmailSignIn: "Confirmar el inicio de sesión por correo electrónico",
  confirmMutationHelp: "Confirma la solicitud de verificación con el enlace que abriste.",
  confirmSignInHelp: "Continúa el inicio de sesión con el enlace que abriste.",
  linkExpired:
    "Este enlace no es válido o ha caducado. Abre el correo más reciente o solicita un nuevo enlace.",
  confirmLinkError:
    "No pudimos confirmar este enlace. Intenta abrir de nuevo el enlace del último correo.",
  confirmAddress: "Confirmar la dirección de correo electrónico",
  continueSignIn: "Continuar con el inicio de sesión",
  linkIdentity: "Vincular identidad",
  unlinkIdentity: "Desvincular identidad",
  mergeAccounts: "Fusionar cuentas",
  proofNumber: "Verificación {number}",
  existingIdentity: "Identidad existente",
  newIdentity: "Nueva identidad",
  verificationProviderError:
    "No pudimos acceder a este proveedor de verificación. Inténtalo de nuevo o elige otro método.",
  verifyWithProvider: "Verificar con {provider}",
  noVerificationMethods:
    "No hay métodos de verificación disponibles. Pide ayuda a la persona que envió esta solicitud.",
  verificationComplete: "Verificación completada",
  verificationCompleteHelp:
    "La persona que envió esta solicitud ya puede finalizar el cambio. La titularidad de la identidad aún no ha cambiado.",
  identityCancelled: "Solicitud de cambio de identidad cancelada",
  identityFinalized: "La solicitud de cambio de identidad ya se ha finalizado",
  identityRecovery:
    "Si aún necesitas verificar tu identidad, pide un nuevo enlace a la persona que envió la solicitud.",
  identityVerificationHelp:
    "Verifica las identidades que aparecen a continuación para que el responsable del proyecto pueda finalizar el cambio.",
  confirmProofError:
    "No pudimos confirmar estas verificaciones. Inténtalo de nuevo o pide ayuda a la persona que envió la solicitud.",
  confirmProof: "Completar la verificación",
  signInExpired: "La solicitud de inicio de sesión ha caducado",
  signInEnded: "Esta solicitud de inicio de sesión ha terminado",
  signInRecovery: "Si aún necesitas acceder, vuelve a la aplicación e inicia sesión de nuevo.",
  continuingSignIn: "Continuando con el inicio de sesión",
  continuingHelp: "Si no se te redirige, vuelve a la aplicación e inicia sesión de nuevo.",
  noSignInMethods: "No hay métodos de inicio de sesión disponibles",
  noSignInMethodsHelp:
    "Vuelve a la aplicación o pide ayuda al responsable del proyecto para iniciar sesión.",
  quickContinue: "Ya tienes una sesión iniciada",
  chooseSignIn: "Elige cómo quieres continuar.",
  signInProviderError:
    "No pudimos acceder a este proveedor de inicio de sesión. Inténtalo de nuevo o elige otro método.",
  continueWithProvider: "Continuar con {provider}",
  lastUsed: "Último usado",
  or: "o",
  reuseSessionError: "No pudimos usar tu sesión actual. Inténtalo de nuevo o elige otro método.",
  reuseSession: "Continuar con tu sesión actual",
  requestInvalid: "No se aceptó la solicitud. Revisa los datos introducidos e inténtalo de nuevo.",
  requestUnauthorized:
    "Esta solicitud ya no está autorizada. Vuelve a la aplicación para empezar de nuevo.",
  requestForbidden: "Esta acción no está disponible para tu solicitud.",
  requestNotFound:
    "Esta solicitud ya no está disponible. Vuelve a la aplicación para empezar de nuevo.",
  requestConflict: "Esta solicitud ha cambiado. Vuelve a la aplicación para empezar de nuevo.",
  requestUnavailable:
    "El servicio no está disponible temporalmente. Inténtalo de nuevo en unos instantes.",
  providerContinuing: "Redirigiendo a {provider}…",
  providerUnavailable: "Este método de inicio de sesión ya no está disponible.",
  providerRestart: "Vuelve a la aplicación e inicia sesión de nuevo.",
  providerContinuationFailed: "No pudimos redirigirte a {provider}.",
} satisfies Record<keyof typeof en, string>;
