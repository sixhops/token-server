import express, { Request, Response } from "express";
import { body, validationResult } from "express-validator";
import jwt from "jsonwebtoken";
import mongoose from "mongoose";
import User, { IUser } from "../models/User";
import { getJWTSecret } from "../config/env";
import { ONE_DAY_S } from "../const/times";

const router = express.Router();

const JWT_OPTIONS: jwt.SignOptions = { algorithm: "HS256", expiresIn: ONE_DAY_S };
const JWT_VERIFY_OPTIONS: jwt.VerifyOptions = { algorithms: ["HS256"] };

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function normalizeEmail(val: unknown): string | null {
  if (typeof val !== "string") return null;
  const trimmed = val.trim();
  return trimmed.length > 0 && EMAIL_REGEX.test(trimmed) ? trimmed : null;
}

function getTokenFromRequest(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7);
  }
  const bodyToken = req.body?.token;
  return typeof bodyToken === "string" ? bodyToken : null;
}

const signupValidators = [
  body("name").trim().isLength({ min: 1, max: 99 }).withMessage("Name must be between 1 and 99 characters"),
  body("email").custom((val) => {
    const e = normalizeEmail(val);
    if (!e) throw new Error("Invalid email address");
    return true;
  }),
  body("password").isLength({ min: 8, max: 99 }).withMessage("Password must be between 8 and 99 characters"),
];

const loginValidators = [
  body("email").custom((val) => {
    const e = normalizeEmail(val);
    if (!e) throw new Error("Invalid email address");
    return true;
  }),
  body("password").notEmpty().withMessage("Password is required"),
];

router.post("/signup", signupValidators, async (req: Request, res: Response): Promise<void> => {
  const result = validationResult(req);
  if (!result.isEmpty()) {
    res.status(400).json({
      type: "auth_error",
      status: 400,
      message: "Invalid input. Check name, email, and password.",
    });
    return;
  }

  const email = normalizeEmail(req.body.email)!;
  const name = String(req.body.name).trim();
  const password = String(req.body.password);

  try {
    const existing = await User.findOne({ email });
    if (existing) {
      res.json({
        type: "auth_error",
        status: 400,
        message: "An error occurred while creating the account",
      });
      return;
    }
    const user = await User.create({ name, email, password });
    const payload = { _id: user._id.toString(), email: user.email };
    const token = jwt.sign(payload, getJWTSecret(), JWT_OPTIONS);
    res.json({
      type: "success",
      status: 200,
      user,
      token,
    });
  } catch (err) {
    console.error("Signup error:", err);
    res.status(500).json({
      type: "db_error",
      status: 500,
      message: "Something went wrong. Please try again later.",
    });
  }
});

router.post("/login", loginValidators, async (req: Request, res: Response): Promise<void> => {
  const result = validationResult(req);
  if (!result.isEmpty()) {
    res.status(400).json({
      type: "auth_error",
      status: 400,
      message: "Invalid email or password.",
    });
    return;
  }

  const email = normalizeEmail(req.body.email)!;
  const password = String(req.body.password);

  const user = await User.findOne({ email });
  if (user) {
    if (user.authenticated(password)) {
      const payload = { _id: user._id.toString(), email: user.email };
      const token = jwt.sign(payload, getJWTSecret(), JWT_OPTIONS);
      res.json({
        type: "success",
        status: 200,
        user,
        token,
      });
    } else {
      res.json({
        type: "auth_error",
        status: 401,
        message: "Email or password is incorrect",
      });
    }
  } else {
    res.json({
      type: "auth_error",
      status: 401,
      message: "Email or password is incorrect",
    });
  }
});

router.post("/me/from/token", (req: Request, res: Response): void => {
  const token = getTokenFromRequest(req);
  if (!token) {
    res.status(401).json({
      type: "auth_error",
      status: 401,
      message: "Please log in again",
    });
    return;
  }

  jwt.verify(
    token,
    getJWTSecret(),
    JWT_VERIFY_OPTIONS,
    async (
      err: jwt.VerifyErrors | null,
      decoded: string | jwt.JwtPayload | undefined,
    ) => {
      if (err || !decoded || typeof decoded === "string") {
        res.status(401).json({
          type: "auth_error",
          status: 401,
          message: "Please log in again",
        });
        return;
      }
      const payload = decoded as jwt.JwtPayload;
      const id = payload._id;
      if (
        typeof id !== "string" ||
        !mongoose.Types.ObjectId.isValid(id)
      ) {
        res.status(401).json({
          type: "auth_error",
          status: 401,
          message: "Please log in again.",
        });
        return;
      }
      try {
        const user = await User.findById(id);
        if (!user) {
          res.status(401).json({
            type: "auth_error",
            status: 401,
            message: "Please log in again.",
          });
          return;
        }
        res.json({
          type: "success",
          status: 200,
          user,
          token,
        });
      } catch (e) {
        console.error("Me/from/token error:", e);
        res.status(500).json({
          type: "db_error",
          status: 500,
          message: "Something went wrong. Please try again later.",
        });
      }
    },
  );
});

export default router;
