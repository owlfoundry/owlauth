import { hostedLoginCopy } from "../../shared/i18n/hosted-login-copy";
import type { en } from "./en";

export const copy = {
  ...hostedLoginCopy.fr,
  logoutContinuing: "Déconnexion en cours…",
  logoutContinuingHelp: "Vous allez bientôt revenir à l’application.",
  secondExistingAccount: "Deuxième compte",
  proofsRequired: "Vérifiez chacun des comptes ci-dessus avant de continuer.",
  emailMethodFixedLogin:
    "Pour utiliser une autre méthode, revenez à l’application et lancez une nouvelle connexion.",
  emailMethodFixedMutation:
    "Pour utiliser une autre méthode, demandez un nouveau lien de vérification à la personne qui a envoyé cette demande.",
  documentTitle: "Authentification hébergée par OwlAuth",
  unavailableTitle: "L’authentification est temporairement indisponible",
  unavailableHelp: "Revenez à l’application et réessayez dans quelques instants.",
  failedTitle: "Impossible de traiter cette demande",
  failedHelp:
    "Revenez à l’application pour recommencer ou demandez un nouveau lien à la personne qui l’a envoyé.",
  invalidTitle: "Impossible d’ouvrir cette demande",
  invalidHelp: "Revenez à l’application ou demandez un nouveau lien à la personne qui l’a envoyé.",
  hostedTitle: "Authentification hébergée",
  hostedHelp:
    "Pour continuer, ouvrez un lien de connexion ou de vérification depuis votre application.",
  invalidEmail: "Saisissez une adresse e-mail valide.",
  emailConflict:
    "Un nouvel e-mail ne peut pas encore être envoyé. Réessayez plus tard ou lancez une nouvelle demande.",
  sendEmailError: "Impossible d’envoyer l’e-mail. Réessayez.",
  invalidCode: "Saisissez le code de vérification à six chiffres.",
  codeExpired: "Ce code est invalide ou a expiré. Vérifiez-le ou demandez un nouveau code.",
  verifyCodeError: "Impossible de vérifier le code. Réessayez.",
  resendWait: " dans {seconds} s",
  back: "Retour",
  verifyEmail: "Vérifier par e-mail",
  enterEmailForCode:
    "Saisissez votre adresse e-mail pour recevoir un code de vérification à usage unique.",
  enterEmailForLink:
    "Saisissez votre adresse e-mail pour recevoir un lien qui vous permettra de continuer.",
  emailAddress: "Adresse e-mail",
  chooseProof: "Comment souhaitez-vous vérifier votre adresse e-mail ?",
  verificationCode: "Code de vérification",
  signInLink: "Lien de connexion",
  verificationLink: "Lien de vérification",
  sendVerificationCode: "Envoyer un code de vérification",
  sendSignInLink: "Envoyer un lien de connexion",
  sendVerificationLink: "Envoyer un lien de vérification",
  enterCode: "Saisissez votre code de vérification",
  checkEmail: "Consultez votre boîte mail",
  checkEmailForCode:
    "Consultez la boîte de réception de {email} pour trouver le code à usage unique.",
  checkEmailForLink:
    "Consultez la boîte de réception de {email} pour trouver le lien qui vous permettra de continuer.",
  expiresAt: "Fin de validité : {time}.",
  verifyCode: "Vérifier le code",
  resendCode: "Envoyer un nouveau code",
  resendLink: "Envoyer un nouveau lien",
  changeEmail: "Utiliser une autre adresse e-mail",
  switchToCode: "Utiliser plutôt un code de vérification",
  switchToCodeLogin:
    "Cette demande utilise un lien envoyé par e-mail. Revenez à l’application et lancez une nouvelle connexion pour choisir un code.",
  switchToCodeMutation:
    "Cette demande utilise un lien envoyé par e-mail. Pour choisir un code, demandez à la personne qui l’a envoyée de lancer une nouvelle vérification.",
  logoutExpiredTitle: "Cette demande de déconnexion n’est plus valide",
  logoutExpiredHelp: "Revenez à l’application et lancez une nouvelle demande de déconnexion.",
  logoutCancelled: "Déconnexion annulée",
  logoutCancelledHelp:
    "La session de votre navigateur n’a pas changé. Vous pouvez fermer cette page et revenir à l’application.",
  signOutOf: "Se déconnecter de {project}",
  logoutDescription: "Cette action met fin à votre session pour ce projet dans ce navigateur.",
  logoutExpiredError: "Cette demande de déconnexion n’est plus valide.",
  confirmLogoutError:
    "Impossible de confirmer la déconnexion. Réessayez ou revenez à l’application.",
  signOut: "Se déconnecter",
  incompleteLink: "Ce lien envoyé par e-mail est incomplet",
  incompleteLinkHelp:
    "Ouvrez de nouveau le lien du dernier e-mail. Si le problème persiste, revenez à la page d’origine et demandez un nouveau lien.",
  confirmEmailVerification: "Confirmer la vérification de l’adresse e-mail",
  confirmEmailSignIn: "Confirmer la connexion par e-mail",
  confirmMutationHelp:
    "Confirmez la demande de vérification à l’aide du lien que vous avez ouvert.",
  confirmSignInHelp: "Poursuivez la connexion à l’aide du lien que vous avez ouvert.",
  linkExpired:
    "Ce lien est invalide ou a expiré. Ouvrez le dernier e-mail ou demandez un nouveau lien.",
  confirmLinkError:
    "Impossible de confirmer ce lien. Essayez de rouvrir le lien du dernier e-mail.",
  confirmAddress: "Confirmer l’adresse e-mail",
  continueSignIn: "Poursuivre la connexion",
  linkIdentity: "Associer l’identité",
  unlinkIdentity: "Dissocier l’identité",
  mergeAccounts: "Fusionner les comptes",
  proofNumber: "Vérification {number}",
  existingIdentity: "Identité existante",
  newIdentity: "Nouvelle identité",
  verificationProviderError:
    "Impossible d’accéder à ce fournisseur de vérification. Réessayez ou choisissez une autre méthode.",
  verifyWithProvider: "Vérifier avec {provider}",
  noVerificationMethods:
    "Aucune méthode de vérification n’est disponible. Demandez de l’aide à la personne qui a envoyé cette demande.",
  verificationComplete: "Vérification terminée",
  verificationCompleteHelp:
    "La personne qui a envoyé cette demande peut maintenant finaliser la modification. Le titulaire de l’identité n’a pas encore changé.",
  identityCancelled: "Demande de modification d’identité annulée",
  identityFinalized: "Demande de modification d’identité déjà finalisée",
  identityRecovery:
    "Si vous devez encore vérifier votre identité, demandez un nouveau lien à la personne qui a envoyé la demande.",
  identityVerificationHelp:
    "Vérifiez les identités ci-dessous pour que le responsable du projet puisse finaliser la modification.",
  confirmProofError:
    "Impossible de confirmer ces vérifications. Réessayez ou demandez de l’aide à la personne qui a envoyé la demande.",
  confirmProof: "Terminer la vérification",
  signInExpired: "Demande de connexion expirée",
  signInEnded: "Cette demande de connexion a pris fin",
  signInRecovery:
    "Si vous avez toujours besoin d’un accès, revenez à l’application et lancez une nouvelle connexion.",
  continuingSignIn: "Connexion en cours",
  continuingHelp:
    "Si la redirection ne se fait pas, revenez à l’application et lancez une nouvelle connexion.",
  noSignInMethods: "Aucune méthode de connexion disponible",
  noSignInMethodsHelp:
    "Revenez à l’application ou demandez au responsable du projet de vous aider à vous connecter.",
  quickContinue: "Session déjà ouverte",
  chooseSignIn: "Choisissez comment vous souhaitez continuer.",
  signInProviderError:
    "Impossible d’accéder à ce fournisseur de connexion. Réessayez ou choisissez une autre méthode.",
  continueWithProvider: "Continuer avec {provider}",
  lastUsed: "Dernier utilisé",
  or: "ou",
  reuseSessionError:
    "Impossible d’utiliser votre session actuelle. Réessayez ou choisissez une autre méthode.",
  reuseSession: "Continuer avec votre session actuelle",
  requestInvalid:
    "La demande n’a pas été acceptée. Vérifiez les informations saisies et réessayez.",
  requestUnauthorized:
    "Cette demande n’est plus autorisée. Revenez à l’application pour recommencer.",
  requestForbidden: "Cette action n’est pas disponible pour votre demande.",
  requestNotFound: "Cette demande n’est plus disponible. Revenez à l’application pour recommencer.",
  requestConflict: "Cette demande a changé. Revenez à l’application pour recommencer.",
  requestUnavailable:
    "Le service est temporairement indisponible. Réessayez dans quelques instants.",
  providerContinuing: "Redirection vers {provider}…",
  providerUnavailable: "Cette méthode de connexion n’est plus disponible.",
  providerRestart: "Revenez à l’application et lancez une nouvelle connexion.",
  providerContinuationFailed: "Impossible de vous rediriger vers {provider}.",
} satisfies Record<keyof typeof en, string>;
