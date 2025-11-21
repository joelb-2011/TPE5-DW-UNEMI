import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import dotenv from "dotenv";
import session from "express-session";
import passport from "passport";
import { Strategy as GoogleStrategy } from "passport-google-oauth20";

dotenv.config();
const app = express();

app.use(cors());
app.use(express.json());

// 🔹 Configurar sesión
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false
}));
app.use(passport.initialize());
app.use(passport.session());

// 🔹 Estrategia Google OAuth
passport.use(new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: process.env.GOOGLE_CALLBACK_URL
}, (accessToken, refreshToken, profile, done) => {
  // Aquí podrías guardar el usuario en MongoDB si quieres
  return done(null, profile);
}));

passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((obj, done) => done(null, obj));

// 🔹 Rutas OAuth
app.get("/auth/google",
  passport.authenticate("google", { scope: ["profile", "email"] })
);

app.get("/auth/google/callback",
  passport.authenticate("google", { failureRedirect: "/auth/failure" }),
  (req, res) => {
    res.send(`<h2>✅ Bienvenido ${req.user.displayName}</h2><p>Autenticado con Google</p>`);
  }
);

app.get("/auth/failure", (req, res) => {
  res.send("❌ Error al autenticar con Google");
});

app.listen(process.env.PORT, () =>
  console.log(`🚀 Servidor OAuth corriendo en puerto ${process.env.PORT}`)
);
