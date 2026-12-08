import type { Locale } from "./locale";

// These messages describe the hosted login card in both Runtime and the Console preview.
export const hostedLoginCopy = {
  en: {
    signInTo: "Sign in to {application}",
    continueEmail: "Continue with email",
    securedBy: "Secured by OwlAuth",
  },
  "zh-CN": {
    signInTo: "登录 {application}",
    continueEmail: "使用邮箱继续",
    securedBy: "由 OwlAuth 提供安全认证",
  },
  "zh-TW": {
    signInTo: "登入 {application}",
    continueEmail: "使用電子郵件繼續",
    securedBy: "由 OwlAuth 提供安全防護",
  },
  ja: {
    signInTo: "{application} にログインする",
    continueEmail: "メールで続行する",
    securedBy: "OwlAuth によって保護されています",
  },
  ko: {
    signInTo: "{application}에 로그인",
    continueEmail: "이메일로 계속하기",
    securedBy: "OwlAuth에서 보호",
  },
  es: {
    signInTo: "Iniciar sesión en {application}",
    continueEmail: "Continuar con correo electrónico",
    securedBy: "Protegido por OwlAuth",
  },
  "pt-BR": {
    signInTo: "Entrar em {application}",
    continueEmail: "Continuar com e-mail",
    securedBy: "Protegido pelo OwlAuth",
  },
  fr: {
    signInTo: "Se connecter à {application}",
    continueEmail: "Continuer avec une adresse e-mail",
    securedBy: "Protégé par OwlAuth",
  },
  de: {
    signInTo: "Bei {application} anmelden",
    continueEmail: "Mit E-Mail fortfahren",
    securedBy: "Geschützt durch OwlAuth",
  },
  ar: {
    signInTo: "تسجيل الدخول إلى {application}",
    continueEmail: "المتابعة بالبريد الإلكتروني",
    securedBy: "الحماية بواسطة OwlAuth",
  },
} satisfies Record<Locale, Record<"signInTo" | "continueEmail" | "securedBy", string>>;
