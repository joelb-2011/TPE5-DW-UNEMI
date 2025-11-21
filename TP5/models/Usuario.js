import express from "express";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

const router = express.Router();

// 🔹 Esquema de usuario
const usuarioSchema = new mongoose.Schema({
  nombre: { type: String, required: true },
  correo: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  edad: Number
});

// Modelo
const Usuario = mongoose.model("Usuario", usuarioSchema);

//////////////////////////////////////////////////////
// 🔹 REGISTRO DE USUARIO (crea cuenta con contraseña)
//////////////////////////////////////////////////////
router.post("/register", async (req, res) => {
  try {
    const { nombre, correo, password, edad } = req.body;

    // Verificar si ya existe
    const existe = await Usuario.findOne({ correo });
    if (existe) return res.status(400).json({ error: "El correo ya está registrado" });

    // Encriptar contraseña
    const hashedPassword = await bcrypt.hash(password, 10);

    const nuevoUsuario = new Usuario({ nombre, correo, password: hashedPassword, edad });
    await nuevoUsuario.save();

    res.json({ mensaje: "Usuario registrado correctamente" });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

//////////////////////////////////////////////////////
// 🔹 LOGIN DE USUARIO (devuelve token JWT)
//////////////////////////////////////////////////////
router.post("/login", async (req, res) => {
  try {
    const { correo, password } = req.body;

    // Buscar usuario
    const usuario = await Usuario.findOne({ correo });
    if (!usuario) return res.status(400).json({ error: "Usuario no encontrado" });

    // Comparar contraseña
    const passwordValida = await bcrypt.compare(password, usuario.password);
    if (!passwordValida) return res.status(400).json({ error: "Contraseña incorrecta" });

    // Crear token JWT
    const token = jwt.sign(
      { id: usuario._id, correo: usuario.correo },
      process.env.JWT_SECRET,
      { expiresIn: "2h" }
    );

    res.json({ mensaje: "Login exitoso", token });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

//////////////////////////////////////////////////////
// 🔹 MIDDLEWARE PARA VERIFICAR TOKEN
//////////////////////////////////////////////////////
function verificarToken(req, res, next) {
  const token = req.headers["authorization"];
  if (!token) return res.status(403).json({ error: "Token requerido" });

  try {
    const decoded = jwt.verify(token.replace("Bearer ", ""), process.env.JWT_SECRET);
    req.usuario = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: "Token inválido o expirado" });
  }
}

//////////////////////////////////////////////////////
// 🔹 RUTA PROTEGIDA (solo con token válido)
//////////////////////////////////////////////////////
router.get("/perfil", verificarToken, async (req, res) => {
  const usuario = await Usuario.findById(req.usuario.id).select("-password");
  res.json(usuario);
});

//////////////////////////////////////////////////////
// 🔹 CRUD DE USUARIOS (mismo que antes, protegido)
//////////////////////////////////////////////////////
router.get("/", verificarToken, async (req, res) => {
  const usuarios = await Usuario.find().select("-password");
  res.json(usuarios);
});

export default router;
