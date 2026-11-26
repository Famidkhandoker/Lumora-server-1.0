import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import jwt from "jsonwebtoken";
import { MongoClient, ServerApiVersion, ObjectId } from "mongodb";
import Stripe from "stripe";
import cookieParser from "cookie-parser";
import nodemailer from "nodemailer";
import { readFileSync } from "node:fs";
import crypto from "node:crypto";
import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore } from "firebase-admin/firestore";

dotenv.config();

// Firebase Admin SDK & Firestore initialization
const serviceAccount = JSON.parse(
  readFileSync(new URL("./serviceAccountKey.json", import.meta.url), "utf8")
);

if (getApps().length === 0) {
  initializeApp({
    credential: cert(serviceAccount),
  });
}

const firebaseAdminAuth = getAuth();
const firestore = getFirestore();

// Gmail SMTP Transporter for OTP delivery
const mailTransporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

// Secure HMAC-SHA256 OTP hash function
const hashOtp = (email, otp) => {
  if (!process.env.OTP_SECRET) {
    throw new Error("OTP_SECRET is missing from environment variables");
  }
  return crypto
    .createHmac("sha256", process.env.OTP_SECRET)
    .update(`${email.toLowerCase()}:${otp}`)
    .digest("hex");
};

const app = express();
const port = process.env.PORT || 5000;

// Stripe
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

// Middleware
app.use(
  cors({
    origin: [
      "http://localhost:5173",
      "http://localhost:5174",
      process.env.CLIENT_URL,
    ],
    credentials: true,
  })
);

// Stripe webhook needs raw body, so we handle it before JSON middleware
app.post(
  "/api/webhook/stripe",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    const sig = req.headers["stripe-signature"];
    let event;

    try {
      event = stripe.webhooks.constructEvent(
        req.body,
        sig,
        process.env.STRIPE_WEBHOOK_SECRET
      );
    } catch (err) {
      console.error("Webhook signature verification failed:", err.message);
      return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    // Handle the checkout.session.completed event
    if (event.type === "checkout.session.completed") {
      const session = event.data.object;

      try {
        await ensureConnection();

        // Check if payment already exists
        const existingPayment = await paymentsCollection.findOne({
          transactionId: session.payment_intent,
        });

        if (!existingPayment && session.payment_status === "paid") {
          const bookingId = session.metadata?.bookingId;
          const pType = session.metadata?.payment_type || "advance";
          const pLabel = pType === "final" ? "Final (50%)" : "Advance (50%)";

          const payment = {
            bookingId,
            userEmail: session.customer_email,
            amount: session.amount_total / 100,
            transactionId: session.payment_intent,
            serviceName: `${session.metadata?.serviceName || "Decoration Service"} - ${pLabel}`,
            originalServiceName: session.metadata?.serviceName || "Decoration Service",
            paymentType: pType,
            paymentLabel: pLabel,
            createdAt: new Date(),
          };

          const paymentResult = await paymentsCollection.insertOne(payment);

          if (bookingId) {
            const b = await bookingsCollection.findOne({ _id: new ObjectId(bookingId) });
            const totalAmount = Number(b?.serviceCost || b?.totalAmount || payment.amount * 2);
            const advanceAmount = b?.advance_amount != null ? b.advance_amount : Math.round(totalAmount * 0.5);
            const remainingAmount = b?.remaining_amount != null ? b.remaining_amount : totalAmount - advanceAmount;

            if (pType === "final") {
              await bookingsCollection.updateOne(
                { _id: new ObjectId(bookingId) },
                {
                  $set: {
                    final_paid: true,
                    remaining_amount: remainingAmount,
                    final_paid_at: new Date(),
                    payment_stage: "fully_paid",
                    isPaid: true,
                    paidAt: new Date(),
                    finalPaymentId: paymentResult.insertedId.toString(),
                  },
                }
              );
            } else {
              await bookingsCollection.updateOne(
                { _id: new ObjectId(bookingId) },
                {
                  $set: {
                    advance_paid: true,
                    advance_amount: advanceAmount,
                    remaining_amount: remainingAmount,
                    advance_paid_at: new Date(),
                    payment_stage: "advance_paid",
                    advancePaymentId: paymentResult.insertedId.toString(),
                  },
                }
              );
            }
          }
        }
      } catch (error) {
        console.error("Webhook processing error:", error);
        return res.status(500).send("Webhook processing failed");
      }
    }

    res.json({ received: true });
  }
);

app.use(express.json());
app.use(cookieParser());

// MongoDB Connection
const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@lumoracluster.y65imfg.mongodb.net/?appName=LumoraCluster`;

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: false,
    deprecationErrors: true,
  },
  maxPoolSize: 10,
  minPoolSize: 1,
});

// JWT Verification Middleware
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).send({ message: "Unauthorized access" });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(401).send({ message: "Unauthorized access" });
    }
    req.user = decoded;
    next();
  });
};

// Verify Admin
const verifyAdmin = async (req, res, next) => {
  const email = req.user.email;
  const user = await usersCollection.findOne({ email });

  if (user?.role !== "admin") {
    return res.status(403).send({ message: "Forbidden access" });
  }
  next();
};

// Verify Decorator
const verifyDecorator = async (req, res, next) => {
  const email = req.user.email;
  const user = await usersCollection.findOne({ email });

  if (user?.role !== "decorator" && user?.role !== "admin") {
    return res.status(403).send({ message: "Forbidden access" });
  }
  next();
};

let usersCollection;
let servicesCollection;
let bookingsCollection;
let paymentsCollection;
let reviewsCollection;
let siteSettingsCollection;
let promotionsCollection;

let isConnected = false;
let connectionPromise = null;

// Ensure MongoDB connection before handling requests
async function ensureConnection() {
  if (isConnected) return;

  if (!connectionPromise) {
    connectionPromise = (async () => {
      try {
        await client.connect();
        isConnected = true;
        console.log("Connected to MongoDB!");

        const database = client.db("LumoraDB");
        usersCollection = database.collection("users");
        servicesCollection = database.collection("services");
        bookingsCollection = database.collection("bookings");
        paymentsCollection = database.collection("payments");
        reviewsCollection = database.collection("reviews");
        siteSettingsCollection = database.collection("siteSettings");
        promotionsCollection = database.collection("promotions");

        // Singleton site settings seed (created once if missing)
        const settingsCount = await siteSettingsCollection.countDocuments();
        if (settingsCount === 0) {
          await siteSettingsCollection.insertOne({
            primary: "#8CC0EB",
            accent: "#5B9BD5",
            text: "#14202C",
            bg: "#FFF9D2",
            cream: "#FFF9D2",
            peach: "#FFEBCC",
            skysoft: "#BFDDF0",
            logoUrl: "",
            brandName: "Lumora",
            updatedAt: new Date(),
          });
        }
        await promotionsCollection.createIndex({ active: 1 });

        // Create indexes
        await servicesCollection.createIndex({
          service_name: "text",
          description: "text",
        });
        await bookingsCollection.createIndex({ userEmail: 1 });
        await bookingsCollection.createIndex({ decoratorEmail: 1 });
      } catch (error) {
        console.error("MongoDB connection error:", error);
        connectionPromise = null; // Reset on error to allow retry
        throw error;
      }
    })();
  }

  return connectionPromise;
}

// Middleware to ensure DB connection before route handlers
const ensureDB = async (req, res, next) => {
  try {
    await ensureConnection();
    next();
  } catch (error) {
    res.status(500).send({ message: "Database connection failed" });
  }
};

// Initialize connection (non-blocking)
ensureConnection().catch(console.error);

// ==================== AUTH ROUTES ====================

// Generate JWT
app.post("/api/jwt", async (req, res) => {
  const user = req.body;
  const token = jwt.sign(user, process.env.JWT_SECRET, { expiresIn: "7d" });
  res.send({ token });
});

// ==================== EMAIL OTP ROUTES (NORMAL USER REGISTRATION) ====================

// 1. Send OTP to email
app.post("/api/email-otp/send", ensureDB, async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();

    // Validate email format
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).send({ message: "A valid email address is required." });
    }

    if (!process.env.SMTP_USER || !process.env.SMTP_PASS || !process.env.OTP_SECRET) {
      console.error("OTP configuration missing (SMTP_USER, SMTP_PASS, or OTP_SECRET)");
      return res.status(500).send({ message: "Email verification service is temporarily unavailable." });
    }

    // Check if user already exists in MongoDB
    const existingUser = await usersCollection.findOne({ email });
    if (existingUser) {
      return res.status(409).send({ message: "An account with this email already exists. Please log in." });
    }

    // Check rate limit in Firestore (minimum 60s cooldown)
    const otpDocRef = firestore.collection("emailOtps").doc(email);
    const existingDoc = await otpDocRef.get();
    const now = new Date();

    if (existingDoc.exists) {
      const data = existingDoc.data();
      if (data.lastSentAt) {
        const lastSentTime = data.lastSentAt.toDate ? data.lastSentAt.toDate().getTime() : new Date(data.lastSentAt).getTime();
        const diffMs = now.getTime() - lastSentTime;
        if (diffMs < 60_000) {
          const remainingSecs = Math.ceil((60_000 - diffMs) / 1000);
          return res.status(429).send({
            message: `Please wait ${remainingSecs} second(s) before requesting another code.`
          });
        }
      }
    }

    // Generate cryptographically secure 6-digit OTP
    const otp = crypto.randomInt(100000, 1000000).toString();
    const otpHash = hashOtp(email, otp);
    const expiresAt = new Date(now.getTime() + 5 * 60 * 1000); // 5 minutes expiration

    // Store securely in Firebase Firestore (never plain text)
    await otpDocRef.set({
      email,
      otpHash,
      attempts: 0,
      verified: false,
      verifiedAt: null,
      createdAt: now,
      lastSentAt: now,
      expiresAt: expiresAt,
    });

    // Send email via Gmail SMTP
    try {
      await mailTransporter.sendMail({
        from: `"Lumora" <${process.env.SMTP_USER}>`,
        to: email,
        subject: "Your Lumora Verification Code",
        text: `Your Lumora verification code is: ${otp}\n\nThis code will expire in 5 minutes.\nDo not share this code with anyone.`,
        html: `
          <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; max-width: 500px; margin: 0 auto; padding: 32px 24px; background: #ffffff; border: 1px solid #f0f0f0; border-radius: 16px;">
            <div style="text-align: center; margin-bottom: 24px;">
              <h2 style="color: #0f172a; margin: 0; font-size: 24px; font-weight: 700;">Lumora Verification</h2>
              <p style="color: #64748b; font-size: 14px; margin-top: 8px;">Please verify your email address to complete your registration.</p>
            </div>
            <div style="background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 12px; padding: 20px; text-align: center; margin: 24px 0;">
              <span style="font-size: 36px; font-weight: 800; letter-spacing: 8px; color: #0284c7; font-family: monospace;">${otp}</span>
            </div>
            <p style="color: #334155; font-size: 14px; line-height: 1.5; margin: 0 0 12px 0;">
              This code will expire in <strong>5 minutes</strong>. If you did not attempt to register on Lumora, you can safely ignore this email.
            </p>
            <hr style="border: none; border-top: 1px solid #f1f5f9; margin: 24px 0;" />
            <p style="color: #94a3b8; font-size: 12px; text-align: center; margin: 0;">
              © ${new Date().getFullYear()} Lumora Event Architecture. All rights reserved.
            </p>
          </div>
        `,
      });
    } catch (mailError) {
      console.error("Nodemailer error:", mailError);
      // Remove temporary OTP record if email failed so user isn't locked out
      await otpDocRef.delete();
      return res.status(500).send({ message: "Failed to send verification email. Please check the email address and try again." });
    }

    res.send({ message: "Verification code sent to your email." });
  } catch (error) {
    console.error("OTP send error:", error);
    res.status(500).send({ message: "Error sending verification code." });
  }
});

// 2. Verify OTP entered by user
app.post("/api/email-otp/verify", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const otp = String(req.body.otp || "").trim();

    if (!email || !otp) {
      return res.status(400).send({ message: "Email and verification code are required." });
    }

    if (!/^\d{6}$/.test(otp)) {
      return res.status(400).send({ message: "Verification code must be exactly 6 digits." });
    }

    const otpDocRef = firestore.collection("emailOtps").doc(email);
    const doc = await otpDocRef.get();

    if (!doc.exists) {
      return res.status(400).send({ message: "No verification code requested or code has expired. Please request a new one." });
    }

    const data = doc.data();
    const now = new Date();

    // Check expiration (5 minutes)
    const expiresAtTime = data.expiresAt?.toDate ? data.expiresAt.toDate().getTime() : new Date(data.expiresAt).getTime();
    if (expiresAtTime < now.getTime()) {
      await otpDocRef.delete();
      return res.status(400).send({ message: "Verification code has expired. Please request a new one." });
    }

    // Check maximum attempts (max 5)
    const currentAttempts = data.attempts || 0;
    if (currentAttempts >= 5) {
      await otpDocRef.delete();
      return res.status(429).send({ message: "Maximum verification attempts exceeded. Please request a new code." });
    }

    // Secure timing-safe comparison of OTP hash
    const incomingHash = hashOtp(email, otp);
    const expectedBuffer = Buffer.from(data.otpHash, "hex");
    const incomingBuffer = Buffer.from(incomingHash, "hex");

    const isMatch =
      expectedBuffer.length === incomingBuffer.length &&
      crypto.timingSafeEqual(expectedBuffer, incomingBuffer);

    if (!isMatch) {
      const nextAttempts = currentAttempts + 1;
      if (nextAttempts >= 5) {
        await otpDocRef.delete();
        return res.status(429).send({ message: "Maximum verification attempts exceeded. Please request a new code." });
      }
      await otpDocRef.update({ attempts: nextAttempts });
      return res.status(400).send({
        message: `Incorrect verification code. ${5 - nextAttempts} attempt(s) remaining.`
      });
    }

    // Mark as verified in Firestore & extend document lifetime to 15 minutes to allow registration completion
    await otpDocRef.update({
      verified: true,
      verifiedAt: now,
      expiresAt: new Date(now.getTime() + 15 * 60 * 1000),
    });

    res.send({ message: "Email verified successfully." });
  } catch (error) {
    console.error("OTP verify error:", error);
    res.status(500).send({ message: "Error verifying code." });
  }
});

// 3. Complete email verification in Firebase Authentication using Firebase Admin SDK
app.post("/api/email-otp/complete", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;
    const token = authHeader?.split(" ")[1];

    if (!token) {
      return res.status(401).send({ message: "Unauthorized access: Token required." });
    }

    // Verify Firebase ID Token
    let decodedToken;
    try {
      decodedToken = await firebaseAdminAuth.verifyIdToken(token);
    } catch (tokenErr) {
      return res.status(401).send({ message: "Invalid or expired Firebase authentication token." });
    }

    const email = (decodedToken.email || "").toLowerCase();
    if (!email) {
      return res.status(400).send({ message: "Token does not contain an associated email address." });
    }

    // Check Firestore doc to ensure OTP was verified
    const otpDocRef = firestore.collection("emailOtps").doc(email);
    const doc = await otpDocRef.get();

    if (!doc.exists || !doc.data().verified) {
      return res.status(403).send({ message: "Email has not been verified via OTP." });
    }

    // Securely update emailVerified to true in Firebase Authentication
    await firebaseAdminAuth.updateUser(decodedToken.uid, {
      emailVerified: true,
    });

    // Delete temporary Firestore OTP document
    await otpDocRef.delete();

    res.send({
      success: true,
      message: "Email successfully verified in Firebase Authentication.",
    });
  } catch (error) {
    console.error("OTP complete error:", error);
    res.status(500).send({ message: "Error completing email verification." });
  }
});

// ==================== USER ROUTES ====================

// Create or Update User
app.post("/api/users", ensureDB, async (req, res) => {
  const user = req.body;
  const query = { email: user.email };
  const existingUser = await usersCollection.findOne(query);

  if (existingUser) {
    return res.send({ message: "User already exists", insertedId: null });
  }

  const result = await usersCollection.insertOne({
    ...user,
    role: "user",
    createdAt: new Date(),
  });
  res.send(result);
});

// Get User by Email
app.get("/api/users/:email", ensureDB, verifyToken, async (req, res) => {
  const email = req.params.email;

  if (email !== req.user.email) {
    return res.status(403).send({ message: "Forbidden access" });
  }

  const user = await usersCollection.findOne({ email });
  res.send(user);
});

// Get All Users (Admin only)
app.get("/api/users", ensureDB, verifyToken, verifyAdmin, async (req, res) => {
  const users = await usersCollection.find().toArray();
  const allServices = await servicesCollection.find().project({ service_name: 1 }).toArray();
  const serviceMap = new Map(allServices.map((s) => [s._id.toString(), s.service_name]));

  const enrichedUsers = users.map((user) => {
    if (user.role === "decorator") {
      const servicesProvided = Array.isArray(user.services)
        ? user.services.map((sId) => serviceMap.get(sId?.toString())).filter(Boolean)
        : (user.specialty ? [user.specialty] : []);
      return { ...user, servicesProvided };
    }
    return user;
  });

  res.send(enrichedUsers);
});

// Update User Role (Admin only)
app.patch(
  "/api/users/:id/role",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    const id = req.params.id;
    const { role, isApproved } = req.body;

    const filter = { _id: new ObjectId(id) };
    const updateDoc = {
      $set: {
        role,
        isApproved: isApproved !== undefined ? isApproved : true,
        updatedAt: new Date(),
      },
    };

    const result = await usersCollection.updateOne(filter, updateDoc);
    res.send(result);
  }
);

// Get All Decorators
app.get("/api/decorators", ensureDB, async (req, res) => {
  const { search } = req.query;
  let query = { role: "decorator", isApproved: true };

  if (search) {
    query.$or = [
      { displayName: { $regex: search, $options: "i" } },
      { specialty: { $regex: search, $options: "i" } },
      { email: { $regex: search, $options: "i" } },
    ];
  }

  const decorators = await usersCollection.find(query).toArray();
  const allServices = await servicesCollection.find().project({ service_name: 1 }).toArray();
  const serviceMap = new Map(allServices.map((s) => [s._id.toString(), s.service_name]));

  const enrichedDecorators = decorators.map((dec) => {
    const servicesProvided = Array.isArray(dec.services)
      ? dec.services.map((sId) => serviceMap.get(sId?.toString())).filter(Boolean)
      : (dec.specialty ? [dec.specialty] : []);
    return { ...dec, servicesProvided };
  });

  res.send(enrichedDecorators);
});

// Update Decorator Services and Info (Admin only)
app.patch(
  "/api/decorators/:id/services",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const { services, phone, displayName } = req.body;

      const filter = { _id: new ObjectId(id) };
      const updateFields = {
        updatedAt: new Date(),
      };

      if (Array.isArray(services)) {
        updateFields.services = services.map((s) => s.toString());
      }
      if (phone !== undefined) {
        updateFields.phone = phone;
      }
      if (displayName !== undefined) {
        updateFields.displayName = displayName;
      }

      const result = await usersCollection.updateOne(filter, { $set: updateFields });
      res.send({ success: true, result });
    } catch (error) {
      console.error("Error updating decorator services:", error);
      res.status(500).send({ message: "Failed to update decorator services" });
    }
  }
);

// Update Decorator Profile
app.patch(
  "/api/decorators/:email",
  ensureDB,
  verifyToken,
  verifyDecorator,
  async (req, res) => {
    const email = req.params.email;
    const updates = req.body;

    if (email !== req.user.email) {
      return res.status(403).send({ message: "Forbidden access" });
    }

    const filter = { email };
    const updateDoc = {
      $set: {
        ...updates,
        updatedAt: new Date(),
      },
    };

    const result = await usersCollection.updateOne(filter, updateDoc);
    res.send(result);
  }
);

// ==================== SERVICE ROUTES ====================

// Get All Services
app.get("/api/services", ensureDB, async (req, res) => {
  const {
    search,
    category,
    minPrice,
    maxPrice,
    page = 1,
    limit = 12,
    sort,
  } = req.query;

  let query = {};

  if (search) {
    query.$text = { $search: search };
  }

  if (category && category !== "all") {
    query.service_category = category;
  }

  if (minPrice || maxPrice) {
    query.cost = {};
    if (minPrice) query.cost.$gte = parseFloat(minPrice);
    if (maxPrice) query.cost.$lte = parseFloat(maxPrice);
  }

  let sortOptions = {};
  if (sort === "price_asc") sortOptions.cost = 1;
  if (sort === "price_desc") sortOptions.cost = -1;
  if (sort === "newest") sortOptions.createdAt = -1;

  const skip = (parseInt(page) - 1) * parseInt(limit);

  const services = await servicesCollection
    .find(query)
    .sort(sortOptions)
    .skip(skip)
    .limit(parseInt(limit))
    .toArray();

  const total = await servicesCollection.countDocuments(query);

  res.send({
    services,
    total,
    page: parseInt(page),
    totalPages: Math.ceil(total / parseInt(limit)),
  });
});

// Get Service by ID
app.get("/api/services/:id", ensureDB, async (req, res) => {
  const id = req.params.id;
  const service = await servicesCollection.findOne({
    _id: new ObjectId(id),
  });
  res.send(service);
});

// Create Service (Admin only)
app.post(
  "/api/services",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    const service = {
      ...req.body,
      createdAt: new Date(),
      bookingCount: 0,
    };

    const result = await servicesCollection.insertOne(service);
    res.send(result);
  }
);

// Update Service (Admin only)
app.patch(
  "/api/services/:id",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    const id = req.params.id;
    const updates = req.body;

    const filter = { _id: new ObjectId(id) };
    const updateDoc = {
      $set: {
        ...updates,
        updatedAt: new Date(),
      },
    };

    const result = await servicesCollection.updateOne(filter, updateDoc);
    res.send(result);
  }
);

// Delete Service (Admin only)
app.delete(
  "/api/services/:id",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    const id = req.params.id;
    const result = await servicesCollection.deleteOne({
      _id: new ObjectId(id),
    });
    res.send(result);
  }
);

// Get Service Categories
app.get("/api/service-categories", ensureDB, async (req, res) => {
  const categories = await servicesCollection.distinct("service_category");
  res.send(categories);
});

// ==================== BOOKING ROUTES ====================

// Create Booking
app.post("/api/bookings", ensureDB, verifyToken, async (req, res) => {
  const totalAmount = Number(req.body.serviceCost || req.body.totalAmount || 0);
  const advanceAmount = Math.round(totalAmount * 0.5);
  const remainingAmount = totalAmount - advanceAmount;

  // Service-based decorator assignment logic:
  // Find approved decorators who provide this exact service
  const serviceIdStr = req.body.serviceId?.toString();
  const serviceNameStr = req.body.serviceName || "";

  let assignedDecorator = null;
  if (serviceIdStr) {
    // 1. Find approved decorators who list this serviceId in their services array
    const eligibleDecorators = await usersCollection
      .find({
        role: "decorator",
        isApproved: true,
        services: serviceIdStr,
      })
      .toArray();

    if (eligibleDecorators.length > 0) {
      assignedDecorator = eligibleDecorators[0];
    } else {
      // Fallback: check if any approved decorator has matching servicesProvided or specialty
      const allApproved = await usersCollection
        .find({ role: "decorator", isApproved: true })
        .toArray();

      const nameMatch = allApproved.find((d) => {
        if (Array.isArray(d.servicesProvided)) {
          return d.servicesProvided.some(
            (sp) => sp.toLowerCase() === serviceNameStr.toLowerCase()
          );
        }
        if (d.specialty) {
          return serviceNameStr.toLowerCase().includes(d.specialty.toLowerCase());
        }
        return false;
      });

      if (nameMatch) {
        assignedDecorator = nameMatch;
      }
    }
  }

  const booking = {
    ...req.body,
    status: assignedDecorator ? "assigned" : "pending",
    decoratorId: assignedDecorator ? assignedDecorator._id.toString() : null,
    decoratorEmail: assignedDecorator ? assignedDecorator.email : null,
    decoratorName: assignedDecorator ? assignedDecorator.displayName : null,
    decoratorPhone: assignedDecorator ? (assignedDecorator.phone || "+880 1712 345678") : null,
    decoratorPhoto: assignedDecorator ? (assignedDecorator.photoURL || "/images/decorators/ryin.jpg") : null,
    assignedAt: assignedDecorator ? new Date() : null,
    noDecoratorAvailable: !assignedDecorator,
    isPaid: false,
    advance_paid: false,
    final_paid: false,
    service_completed: false,
    advance_amount: advanceAmount,
    remaining_amount: remainingAmount,
    payment_stage: "unpaid",
    createdAt: new Date(),
  };

  const result = await bookingsCollection.insertOne(booking);

  // Increment booking count for service
  await servicesCollection.updateOne(
    { _id: new ObjectId(booking.serviceId) },
    { $inc: { bookingCount: 1 } }
  );

  res.send({ ...result, booking });
});

// Helper to normalize 50/50 payment fields for legacy & current bookings
const normalizeBookingData = (b) => {
  if (!b) return b;
  const totalAmount = Number(b.serviceCost || b.totalAmount || 0);
  const advance_amount =
    b.advance_amount != null ? b.advance_amount : Math.round(totalAmount * 0.5);
  const remaining_amount =
    b.remaining_amount != null
      ? b.remaining_amount
      : totalAmount - advance_amount;

  let payment_stage = b.payment_stage;
  let advance_paid = Boolean(b.advance_paid);
  let final_paid = Boolean(b.final_paid);
  let service_completed = Boolean(
    b.service_completed || b.status === "completed"
  );

  if (!payment_stage) {
    if (b.isPaid) {
      payment_stage = "fully_paid";
      advance_paid = true;
      final_paid = true;
      service_completed = true;
    } else {
      payment_stage = "unpaid";
      advance_paid = false;
      final_paid = false;
    }
  } else if (
    (payment_stage === "advance_paid" || advance_paid) &&
    !final_paid
  ) {
    // Flexible 50/50: Remaining payment is unlocked and payable at any time!
    payment_stage = "final_due";
  } else if (final_paid || b.isPaid) {
    payment_stage = "fully_paid";
  }

  return {
    ...b,
    advance_paid,
    advance_amount,
    final_paid,
    remaining_amount,
    service_completed,
    payment_stage,
  };
};

// Get User Bookings
app.get(
  "/api/bookings/user/:email",
  ensureDB,
  verifyToken,
  async (req, res) => {
    const email = req.params.email;
    const { page = 1, limit = 50, sort } = req.query;

    if (email.toLowerCase() !== req.user.email?.toLowerCase()) {
      return res.status(403).send({ message: "Forbidden access" });
    }

    let sortOptions = { createdAt: -1 };
    if (sort === "date_asc") sortOptions = { bookingDate: 1 };
    if (sort === "date_desc") sortOptions = { bookingDate: -1 };

    const skip = (parseInt(page) - 1) * parseInt(limit);

    const userEmailRegex = new RegExp(`^${email.trim()}$`, "i");
    const query = {
      $or: [
        { userEmail: { $regex: userEmailRegex } },
        { customerEmail: { $regex: userEmailRegex } },
        { email: { $regex: userEmailRegex } },
      ],
    };

    const bookings = await bookingsCollection
      .find(query)
      .sort(sortOptions)
      .skip(skip)
      .limit(parseInt(limit))
      .toArray();

    const total = await bookingsCollection.countDocuments(query);

    // Enrich bookings with decorator details & services provided
    const allServices = await servicesCollection.find().project({ service_name: 1 }).toArray();
    const serviceMap = new Map(allServices.map((s) => [s._id.toString(), s.service_name]));

    const enrichedBookings = await Promise.all(
      bookings.map(async (b) => {
        let decorator = null;
        let isDecoratorValid = false;

        // 1. If booking already has a decorator assigned, verify they provide the exact booked service
        if (b.decoratorId || b.decoratorEmail) {
          let query;
          try {
            query = b.decoratorId ? { _id: new ObjectId(b.decoratorId) } : { email: b.decoratorEmail };
          } catch {
            query = { email: b.decoratorEmail };
          }
          const decUser = await usersCollection.findOne(query);

          if (decUser && decUser.isApproved) {
            const servicesProvided = Array.isArray(decUser.services)
              ? decUser.services.map((sId) => serviceMap.get(sId?.toString())).filter(Boolean)
              : (decUser.specialty ? [decUser.specialty] : []);

            // Check if decorator provides this booking's exact service
            const matchesService =
              (Array.isArray(decUser.services) && b.serviceId && decUser.services.some((sId) => sId.toString() === b.serviceId.toString())) ||
              (servicesProvided.length > 0 && b.serviceName && servicesProvided.some((sp) => sp.toLowerCase() === b.serviceName.toLowerCase()));

            if (matchesService) {
              isDecoratorValid = true;
              decorator = {
                _id: decUser._id.toString(),
                displayName: decUser.displayName,
                email: decUser.email,
                phone: decUser.phone || b.decoratorPhone || "+880 1712 345678",
                photoURL: decUser.photoURL || b.decoratorPhoto || "/images/decorators/ryin.jpg",
                isApproved: decUser.isApproved,
                servicesProvided,
              };
            }
          }
        }

        // 2. If no valid decorator assigned who provides this service, find an approved decorator who does
        if (!isDecoratorValid) {
          let eligibleDec = null;
          if (b.serviceId) {
            eligibleDec = await usersCollection.findOne({
              role: "decorator",
              isApproved: true,
              services: b.serviceId.toString(),
            });
          }

          if (!eligibleDec && b.serviceName) {
            const allApproved = await usersCollection.find({ role: "decorator", isApproved: true }).toArray();
            eligibleDec = allApproved.find((d) => {
              const provided = Array.isArray(d.services)
                ? d.services.map((sId) => serviceMap.get(sId?.toString())).filter(Boolean)
                : (d.specialty ? [d.specialty] : []);
              return provided.some((sp) => sp.toLowerCase() === b.serviceName.toLowerCase());
            });
          }

          if (eligibleDec) {
            const servicesProvided = Array.isArray(eligibleDec.services)
              ? eligibleDec.services.map((sId) => serviceMap.get(sId?.toString())).filter(Boolean)
              : [b.serviceName];

            decorator = {
              _id: eligibleDec._id.toString(),
              displayName: eligibleDec.displayName,
              email: eligibleDec.email,
              phone: eligibleDec.phone || "+880 1712 345678",
              photoURL: eligibleDec.photoURL || "/images/decorators/ryin.jpg",
              isApproved: true,
              servicesProvided,
            };

            // Persist valid assignment in MongoDB
            await bookingsCollection.updateOne(
              { _id: b._id },
              {
                $set: {
                  decoratorId: eligibleDec._id.toString(),
                  decoratorEmail: eligibleDec.email,
                  decoratorName: eligibleDec.displayName,
                  decoratorPhone: eligibleDec.phone || "+880 1712 345678",
                  decoratorPhoto: eligibleDec.photoURL || "/images/decorators/ryin.jpg",
                  status: b.status === "pending" ? "assigned" : b.status,
                  noDecoratorAvailable: false,
                },
              }
            );
          } else {
            // No decorator provides this service
            decorator = null;
            if (b.decoratorId || b.decoratorEmail) {
              // Clear previous unrelated decorator assignment from DB
              await bookingsCollection.updateOne(
                { _id: b._id },
                {
                  $set: {
                    decoratorId: null,
                    decoratorEmail: null,
                    decoratorName: null,
                    noDecoratorAvailable: true,
                  },
                }
              );
            }
          }
        }

        return {
          ...b,
          decoratorName: decorator ? decorator.displayName : b.decoratorName,
          decoratorEmail: decorator ? decorator.email : b.decoratorEmail,
          decoratorPhone: decorator ? decorator.phone : b.decoratorPhone,
          decoratorPhoto: decorator ? decorator.photoURL : b.decoratorPhoto,
          decorator,
          noDecoratorAvailable: !decorator,
        };
      })
    );

    res.send({
      bookings: enrichedBookings.map(normalizeBookingData),
      total,
      page: parseInt(page),
      totalPages: Math.ceil(total / parseInt(limit)),
    });
  }
);

// Get Decorator Bookings
app.get(
  "/api/bookings/decorator/:email",
  ensureDB,
  verifyToken,
  verifyDecorator,
  async (req, res) => {
    const email = req.params.email;

    if (email !== req.user.email) {
      return res.status(403).send({ message: "Forbidden access" });
    }

    const bookings = await bookingsCollection
      .find({ decoratorEmail: email })
      .sort({ bookingDate: 1 })
      .toArray();

    res.send(bookings.map(normalizeBookingData));
  }
);

// Get All Bookings (Admin only)
app.get(
  "/api/bookings",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    const { status, sort } = req.query;

    let query = {};
    if (status && status !== "all") {
      query.status = status;
    }

    let sortOptions = { createdAt: -1 };
    if (sort === "date") sortOptions = { bookingDate: -1 };

    const bookings = await bookingsCollection
      .find(query)
      .sort(sortOptions)
      .toArray();
    res.send(bookings.map(normalizeBookingData));
  }
);

// Get Single Booking
app.get("/api/bookings/:id", ensureDB, verifyToken, async (req, res) => {
  const id = req.params.id;
  const booking = await bookingsCollection.findOne({
    _id: new ObjectId(id),
  });
  res.send(normalizeBookingData(booking));
});

// Update Booking
app.patch("/api/bookings/:id", ensureDB, verifyToken, async (req, res) => {
  const id = req.params.id;
  const updates = req.body;

  const filter = { _id: new ObjectId(id) };
  const updateDoc = {
    $set: {
      ...updates,
      updatedAt: new Date(),
    },
  };

  const result = await bookingsCollection.updateOne(filter, updateDoc);
  res.send(result);
});

// Assign Decorator (Admin only)
app.patch(
  "/api/bookings/:id/assign",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const { decoratorId, decoratorEmail, decoratorName } = req.body;

      const booking = await bookingsCollection.findOne({ _id: new ObjectId(id) });
      if (!booking) {
        return res.status(404).send({ message: "Booking not found" });
      }

      // Look up decorator
      let decQuery;
      if (decoratorId) {
        try {
          decQuery = { _id: new ObjectId(decoratorId) };
        } catch {
          decQuery = { email: decoratorEmail };
        }
      } else {
        decQuery = { email: decoratorEmail };
      }

      const decorator = await usersCollection.findOne(decQuery);

      if (!decorator || decorator.role !== "decorator") {
        return res.status(400).send({ message: "Selected user is not a valid decorator." });
      }

      // Rule: Only Admin-approved and enabled decorators can be assigned
      if (!decorator.isApproved) {
        return res.status(400).send({
          message: "Only approved and active decorators can be assigned to bookings.",
        });
      }

      // Rule: Admin can only assign a decorator who provides the service associated with that booking
      if (Array.isArray(decorator.services) && decorator.services.length > 0 && booking.serviceId) {
        const providesService = decorator.services.some(
          (sId) => sId.toString() === booking.serviceId.toString()
        );
        if (!providesService) {
          return res.status(400).send({
            message: "This decorator does not provide the service associated with this booking.",
          });
        }
      }

      const filter = { _id: new ObjectId(id) };
      const updateDoc = {
        $set: {
          decoratorId: decorator._id.toString(),
          decoratorEmail: decorator.email,
          decoratorName: decorator.displayName || decoratorName,
          decoratorPhone: decorator.phone || "+880 1712 345678",
          decoratorPhoto: decorator.photoURL || "/images/decorators/ryin.jpg",
          status: "assigned",
          assignedAt: new Date(),
        },
      };

      const result = await bookingsCollection.updateOne(filter, updateDoc);
      res.send({ success: true, message: "Decorator assigned successfully", result });
    } catch (error) {
      console.error("Assign decorator error:", error);
      res.status(500).send({ message: "Failed to assign decorator" });
    }
  }
);

// Update Project Status (Decorator)
app.patch(
  "/api/bookings/:id/status",
  ensureDB,
  verifyToken,
  verifyDecorator,
  async (req, res) => {
    try {
      const id = req.params.id;
      const { status } = req.body;

      const booking = await bookingsCollection.findOne({ _id: new ObjectId(id) });
      if (!booking) {
        return res.status(404).send({ message: "Booking not found" });
      }

      const updateSet = {
        status,
        [`statusHistory.${status}`]: new Date(),
        updatedAt: new Date(),
      };

      // If status is marked as completed, validate advance payment and update 50/50 stage
      if (status === "completed") {
        const isAdvanceDone =
          booking.advance_paid ||
          booking.isPaid ||
          booking.payment_stage === "advance_paid" ||
          booking.payment_stage === "fully_paid";

        if (!isAdvanceDone) {
          return res.status(400).send({
            message: "Advance payment (50%) must be paid before completing the service.",
          });
        }

        updateSet.service_completed = true;
        updateSet.service_completed_at = new Date();
        updateSet.payment_stage =
          booking.final_paid || booking.isPaid ? "fully_paid" : "final_due";
      }

      const filter = { _id: new ObjectId(id) };
      const updateDoc = { $set: updateSet };

      const result = await bookingsCollection.updateOne(filter, updateDoc);
      res.send(result);
    } catch (err) {
      console.error("Status update error:", err);
      res.status(500).send({ message: "Failed to update project status" });
    }
  }
);

// Mark Service Completed (Decorator or Admin) - Unlocks remaining 50%
app.patch(
  "/api/bookings/:id/service-complete",
  ensureDB,
  verifyToken,
  verifyDecorator,
  async (req, res) => {
    try {
      const id = req.params.id;
      const booking = await bookingsCollection.findOne({ _id: new ObjectId(id) });

      if (!booking) {
        return res.status(404).send({ message: "Booking not found" });
      }

      const isAdvanceDone =
        booking.advance_paid ||
        booking.isPaid ||
        booking.payment_stage === "advance_paid" ||
        booking.payment_stage === "fully_paid";

      if (!isAdvanceDone) {
        return res.status(400).send({
          message:
            "Advance payment (50%) must be paid before marking service as completed.",
        });
      }

      const now = new Date();
      const newStage =
        booking.final_paid || booking.isPaid ? "fully_paid" : "final_due";

      const result = await bookingsCollection.updateOne(
        { _id: new ObjectId(id) },
        {
          $set: {
            service_completed: true,
            service_completed_at: now,
            status: "completed",
            payment_stage: newStage,
            [`statusHistory.completed`]: now,
            updatedAt: now,
          },
        }
      );

      res.send({
        success: true,
        message: "Service marked as completed. Final payment is now unlocked.",
        result,
      });
    } catch (err) {
      console.error("Error completing service:", err);
      res.status(500).send({ message: "Failed to mark service completed" });
    }
  }
);

// Cancel Booking
app.delete("/api/bookings/:id", ensureDB, verifyToken, async (req, res) => {
  const id = req.params.id;
  const booking = await bookingsCollection.findOne({
    _id: new ObjectId(id),
  });

  if (!booking) {
    return res.status(404).send({ message: "Booking not found" });
  }

  if (booking.userEmail !== req.user.email) {
    return res.status(403).send({ message: "Forbidden access" });
  }

  // Cancel only allowed while nothing is paid
  if (
    booking.isPaid ||
    booking.advance_paid ||
    (booking.payment_stage && booking.payment_stage !== "unpaid")
  ) {
    return res.status(400).send({
      message: "Cannot cancel paid booking. Please contact support.",
    });
  }

  const result = await bookingsCollection.deleteOne({
    _id: new ObjectId(id),
  });
  res.send(result);
});

// ==================== PAYMENT ROUTES ====================

// Create Payment Intent
app.post("/api/create-payment-intent", verifyToken, async (req, res) => {
  try {
    const { amount, bookingId, payment_type = "advance" } = req.body;

    if (bookingId) {
      await ensureConnection();
      const booking = await bookingsCollection.findOne({ _id: new ObjectId(bookingId) });
      if (booking) {
        if (payment_type === "final") {
          const isAdvanceDone =
            booking.advance_paid ||
            booking.isPaid ||
            booking.payment_stage === "advance_paid" ||
            booking.payment_stage === "final_due";

          if (!isAdvanceDone) {
            return res.status(400).send({
              message: "Advance payment (50%) must be paid before final payment.",
            });
          }

          if (booking.final_paid || booking.payment_stage === "fully_paid") {
            return res.status(400).send({
              message: "Final payment has already been completed.",
            });
          }
        } else {
          // Advance payment
          if (
            booking.advance_paid ||
            booking.isPaid ||
            booking.payment_stage === "advance_paid" ||
            booking.payment_stage === "fully_paid"
          ) {
            return res.status(400).send({
              message: "Advance payment has already been completed.",
            });
          }
        }
      }
    }

    const amountInCents = Math.round(amount * 100);

    const paymentIntent = await stripe.paymentIntents.create({
      amount: amountInCents,
      currency: "bdt",
      payment_method_types: ["card"],
      metadata: {
        bookingId: bookingId || "",
        payment_type: payment_type || "advance",
      },
    });

    res.send({ clientSecret: paymentIntent.client_secret });
  } catch (err) {
    console.error("Payment intent error:", err);
    res.status(500).send({ message: "Failed to create payment intent" });
  }
});

// Save Payment
app.post("/api/payments", ensureDB, verifyToken, async (req, res) => {
  try {
    const {
      bookingId,
      userEmail,
      userName,
      serviceName,
      currency = "bdt",
      paymentMethod = "card",
      transactionId,
      payment_type,
      paymentType,
    } = req.body;

    if (!bookingId) {
      return res.status(400).send({ message: "bookingId is required" });
    }

    const booking = await bookingsCollection.findOne({
      _id: new ObjectId(bookingId),
    });

    if (!booking) {
      return res.status(404).send({ message: "Booking not found" });
    }

    const totalAmount = Number(
      booking.serviceCost || booking.totalAmount || req.body.amount || 0
    );
    const advanceAmount =
      booking.advance_amount != null
        ? booking.advance_amount
        : Math.round(totalAmount * 0.5);
    const remainingAmount =
      booking.remaining_amount != null
        ? booking.remaining_amount
        : totalAmount - advanceAmount;

    const chosenType =
      payment_type ||
      paymentType ||
      (booking.advance_paid && !booking.final_paid ? "final" : "advance");

    const now = new Date();
    const finalTxnId =
      transactionId ||
      `txn_${chosenType}_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`;

    // Prevent double payment for same transaction
    const existingPayment = await paymentsCollection.findOne({
      transactionId: finalTxnId,
    });
    if (existingPayment) {
      return res.send({
        success: true,
        payment: existingPayment,
        message: "Payment already recorded",
      });
    }

    if (chosenType === "final") {
      const isAdvanceDone =
        booking.advance_paid ||
        booking.isPaid ||
        booking.payment_stage === "advance_paid" ||
        booking.payment_stage === "final_due";

      if (!isAdvanceDone) {
        return res.status(400).send({
          message: "Advance payment is required before final payment.",
        });
      }

      if (booking.final_paid || booking.payment_stage === "fully_paid") {
        return res.status(400).send({
          message: "Final payment has already been completed.",
        });
      }

      const payment = {
        bookingId: bookingId.toString(),
        userEmail: userEmail || booking.userEmail,
        userName: userName || booking.userName,
        serviceName: `${booking.serviceName || serviceName} - Final (50%)`,
        originalServiceName: booking.serviceName || serviceName,
        amount: remainingAmount,
        currency,
        paymentMethod,
        paymentType: "final",
        paymentLabel: "Final (50%)",
        transactionId: finalTxnId,
        createdAt: now,
      };

      const result = await paymentsCollection.insertOne(payment);

      await bookingsCollection.updateOne(
        { _id: new ObjectId(bookingId) },
        {
          $set: {
            final_paid: true,
            remaining_amount: remainingAmount,
            final_paid_at: now,
            payment_stage: "fully_paid",
            isPaid: true,
            paidAt: now,
            finalPaymentId: result.insertedId.toString(),
            updatedAt: now,
          },
        }
      );

      return res.send({ ...result, payment });
    } else {
      // Advance payment
      if (
        booking.advance_paid ||
        booking.isPaid ||
        booking.payment_stage === "advance_paid" ||
        booking.payment_stage === "fully_paid"
      ) {
        return res.status(400).send({
          message: "Advance payment has already been completed.",
        });
      }

      const payment = {
        bookingId: bookingId.toString(),
        userEmail: userEmail || booking.userEmail,
        userName: userName || booking.userName,
        serviceName: `${booking.serviceName || serviceName} - Advance (50%)`,
        originalServiceName: booking.serviceName || serviceName,
        amount: advanceAmount,
        currency,
        paymentMethod,
        paymentType: "advance",
        paymentLabel: "Advance (50%)",
        transactionId: finalTxnId,
        createdAt: now,
      };

      const result = await paymentsCollection.insertOne(payment);

      await bookingsCollection.updateOne(
        { _id: new ObjectId(bookingId) },
        {
          $set: {
            advance_paid: true,
            advance_amount: advanceAmount,
            remaining_amount: remainingAmount,
            advance_paid_at: now,
            payment_stage: "advance_paid",
            advancePaymentId: result.insertedId.toString(),
            updatedAt: now,
          },
        }
      );

      return res.send({ ...result, payment });
    }
  } catch (err) {
    console.error("Save payment error:", err);
    res.status(500).send({ message: "Failed to record payment" });
  }
});

// Get User Payments
app.get(
  "/api/payments/user/:email",
  ensureDB,
  verifyToken,
  async (req, res) => {
    const email = req.params.email;

    if (email !== req.user.email) {
      return res.status(403).send({ message: "Forbidden access" });
    }

    const payments = await paymentsCollection
      .find({ userEmail: email })
      .sort({ createdAt: -1 })
      .toArray();

    res.send(payments);
  }
);

// Create Checkout Session
app.post("/api/create-checkout-session", ensureDB, verifyToken, async (req, res) => {
  try {
    const {
      bookingId,
      amount,
      serviceName,
      userEmail,
      payment_type = "advance",
    } = req.body;

    const booking = await bookingsCollection.findOne({
      _id: new ObjectId(bookingId),
    });

    if (!booking) {
      return res.status(404).send({ message: "Booking not found" });
    }

    const totalAmount = Number(
      booking.serviceCost || booking.totalAmount || amount || 0
    );
    const advanceAmount =
      booking.advance_amount != null
        ? booking.advance_amount
        : Math.round(totalAmount * 0.5);
    const remainingAmount =
      booking.remaining_amount != null
        ? booking.remaining_amount
        : totalAmount - advanceAmount;

    const chargeAmount = payment_type === "final" ? remainingAmount : advanceAmount;
    const label = payment_type === "final" ? "Final (50%)" : "Advance (50%)";

    if (payment_type === "final") {
      const isAdvanceDone =
        booking.advance_paid ||
        booking.isPaid ||
        booking.payment_stage === "advance_paid" ||
        booking.payment_stage === "final_due";

      if (!isAdvanceDone) {
        return res.status(400).send({
          message: "Advance payment is required before final payment.",
        });
      }

      if (booking.final_paid || booking.payment_stage === "fully_paid") {
        return res.status(400).send({
          message: "Final payment has already been completed.",
        });
      }
    } else {
      if (
        booking.advance_paid ||
        booking.isPaid ||
        booking.payment_stage === "advance_paid" ||
        booking.payment_stage === "fully_paid"
      ) {
        return res.status(400).send({
          message: "Advance payment has already been completed.",
        });
      }
    }

    const session = await stripe.checkout.sessions.create({
      payment_method_types: ["card"],
      line_items: [
        {
          price_data: {
            currency: "bdt",
            product_data: {
              name: `${serviceName} - ${label}`,
              description: "Professional Decoration Service",
            },
            unit_amount: Math.round(chargeAmount * 100),
          },
          quantity: 1,
        },
      ],
      mode: "payment",
      success_url: `${process.env.CLIENT_URL}/payment/success?session_id={CHECKOUT_SESSION_ID}&booking_id=${bookingId}&payment_type=${payment_type}`,
      cancel_url: `${process.env.CLIENT_URL}/payment/cancel?booking_id=${bookingId}`,
      customer_email: userEmail,
      metadata: {
        bookingId: bookingId,
        serviceName: serviceName,
        payment_type: payment_type,
      },
    });

    res.send({ sessionId: session.id, url: session.url });
  } catch (error) {
    console.error("Checkout session error:", error);
    res.status(500).send({ message: "Failed to create checkout session" });
  }
});

// Verify Payment and Update Booking (Client-side verification)
app.post("/api/verify-payment", ensureDB, verifyToken, async (req, res) => {
  try {
    const { sessionId, bookingId } = req.body;

    if (!sessionId || !bookingId) {
      return res.status(400).send({
        success: false,
        message: "Missing sessionId or bookingId",
      });
    }

    const session = await stripe.checkout.sessions.retrieve(sessionId);

    if (session.payment_status === "paid") {
      // Check if payment already exists
      const existingPayment = await paymentsCollection.findOne({
        transactionId: session.payment_intent,
      });

      if (existingPayment) {
        return res.send({
          success: true,
          payment: existingPayment,
          message: "Payment already verified",
        });
      }

      const pType = session.metadata?.payment_type || "advance";
      const pLabel = pType === "final" ? "Final (50%)" : "Advance (50%)";

      const payment = {
        bookingId,
        userEmail: session.customer_email,
        amount: session.amount_total / 100,
        transactionId: session.payment_intent,
        serviceName: `${session.metadata?.serviceName || "Decoration Service"} - ${pLabel}`,
        originalServiceName: session.metadata?.serviceName || "Decoration Service",
        paymentType: pType,
        paymentLabel: pLabel,
        createdAt: new Date(),
      };

      const paymentResult = await paymentsCollection.insertOne(payment);

      const booking = await bookingsCollection.findOne({
        _id: new ObjectId(bookingId),
      });

      const totalAmount = Number(
        booking?.serviceCost || booking?.totalAmount || payment.amount * 2
      );
      const advanceAmount =
        booking?.advance_amount != null
          ? booking.advance_amount
          : Math.round(totalAmount * 0.5);
      const remainingAmount =
        booking?.remaining_amount != null
          ? booking.remaining_amount
          : totalAmount - advanceAmount;

      if (pType === "final") {
        await bookingsCollection.updateOne(
          { _id: new ObjectId(bookingId) },
          {
            $set: {
              final_paid: true,
              remaining_amount: remainingAmount,
              final_paid_at: new Date(),
              payment_stage: "fully_paid",
              isPaid: true,
              paidAt: new Date(),
              finalPaymentId: paymentResult.insertedId.toString(),
            },
          }
        );
      } else {
        await bookingsCollection.updateOne(
          { _id: new ObjectId(bookingId) },
          {
            $set: {
              advance_paid: true,
              advance_amount: advanceAmount,
              remaining_amount: remainingAmount,
              advance_paid_at: new Date(),
              payment_stage: "advance_paid",
              advancePaymentId: paymentResult.insertedId.toString(),
            },
          }
        );
      }

      res.send({ success: true, payment });
    } else {
      res
        .status(400)
        .send({ success: false, message: "Payment not completed" });
    }
  } catch (error) {
    console.error("Payment verification error:", error);
    res.status(500).send({
      success: false,
      message: "Failed to verify payment",
      error: error.message,
    });
  }
});

// Get Decorator Earnings
app.get(
  "/api/payments/decorator/:email",
  ensureDB,
  verifyToken,
  verifyDecorator,
  async (req, res) => {
    const email = req.params.email;

    if (email !== req.user.email) {
      return res.status(403).send({ message: "Forbidden access" });
    }

    const payments = await paymentsCollection
      .find({ decoratorEmail: email })
      .toArray();

    const totalEarnings = payments.reduce((sum, p) => sum + p.amount, 0);

    res.send({ payments, totalEarnings });
  }
);

// Get All Payments (Admin only)
app.get(
  "/api/payments",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    const payments = await paymentsCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();
    res.send(payments);
  }
);

// ==================== ANALYTICS ROUTES (Admin) ====================

app.get(
  "/api/analytics/dashboard",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const totalRevenue = await paymentsCollection
        .aggregate([{ $group: { _id: null, total: { $sum: "$amount" } } }])
        .toArray();

      const totalBookings = await bookingsCollection.countDocuments();
      const paidBookings = await bookingsCollection.countDocuments({
        isPaid: true,
      });
      const totalUsers = await usersCollection.countDocuments({
        role: "user",
      });
      const totalDecorators = await usersCollection.countDocuments({
        role: "decorator",
      });

      const serviceDemand = await bookingsCollection
        .aggregate([
          {
            $group: {
              _id: "$serviceName",
              count: { $sum: 1 },
            },
          },
          { $sort: { count: -1 } },
          { $limit: 10 },
        ])
        .toArray();

      const monthlyRevenue = await paymentsCollection
        .aggregate([
          {
            $group: {
              _id: {
                month: { $month: "$createdAt" },
                year: { $year: "$createdAt" },
              },
              revenue: { $sum: "$amount" },
            },
          },
          { $sort: { "_id.year": 1, "_id.month": 1 } },
        ])
        .toArray();

      res.send({
        totalRevenue: totalRevenue[0]?.total || 0,
        totalBookings,
        paidBookings,
        totalUsers,
        totalDecorators,
        serviceDemand,
        monthlyRevenue,
      });
    } catch (error) {
      console.error("Analytics error:", error);
      res.status(500).send({
        message: "Error fetching analytics",
        totalRevenue: 0,
        totalBookings: 0,
        paidBookings: 0,
        totalUsers: 0,
        totalDecorators: 0,
        serviceDemand: [],
        monthlyRevenue: [],
      });
    }
  }
);

// ==================== REVIEW ROUTES ====================

app.post("/api/reviews", ensureDB, verifyToken, async (req, res) => {
  const review = {
    ...req.body,
    createdAt: new Date(),
  };

  const result = await reviewsCollection.insertOne(review);
  res.send(result);
});

app.get("/api/reviews/service/:serviceId", ensureDB, async (req, res) => {
  const serviceId = req.params.serviceId;
  const reviews = await reviewsCollection
    .find({ serviceId })
    .sort({ createdAt: -1 })
    .toArray();

  res.send(reviews);
});

// ==================== SITE SETTINGS ROUTES ====================
// Public: anyone can read the current site settings (colors, logo, brand)
app.get("/api/site-settings", ensureDB, async (req, res) => {
  try {
    const settings = await siteSettingsCollection.findOne({});
    if (!settings) {
      return res.send({
        primary: "#8CC0EB",
        accent: "#5B9BD5",
        text: "#14202C",
        bg: "#FFF9D2",
        cream: "#FFF9D2",
        peach: "#FFEBCC",
        skysoft: "#BFDDF0",
        logoUrl: "",
        brandName: "Lumora",
      });
    }
    res.send(settings);
  } catch (error) {
    res.status(500).send({ message: "Failed to load site settings" });
  }
});

// Admin only: update the site settings (singleton document)
app.put(
  "/api/site-settings",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const body = req.body || {};
      const allowed = {
        primary: body.primary,
        accent: body.accent,
        text: body.text,
        bg: body.bg,
        cream: body.cream,
        peach: body.peach,
        skysoft: body.skysoft,
        logoUrl: body.logoUrl,
        brandName: body.brandName,
        updatedAt: new Date(),
      };
      // Strip undefined keys so we always keep existing values
      Object.keys(allowed).forEach((k) => {
        if (allowed[k] === undefined) delete allowed[k];
      });
      const result = await siteSettingsCollection.updateOne(
        {},
        { $set: allowed },
        { upsert: true }
      );
      const updated = await siteSettingsCollection.findOne({});
      res.send({ message: "Site settings updated", settings: updated, result });
    } catch (error) {
      console.error("Update settings error:", error);
      res.status(500).send({ message: "Failed to update site settings" });
    }
  }
);

// ==================== PROMOTIONS ROUTES ====================
// Public: get the single active promotion for the auto-open modal
app.get("/api/promotions/active", ensureDB, async (req, res) => {
  try {
    const now = new Date();
    const promo = await promotionsCollection.findOne({
      active: true,
      $and: [
        {
          $or: [
            { startDate: { $exists: false } },
            { startDate: null },
            { startDate: { $lte: now } },
          ],
        },
        {
          $or: [
            { endDate: { $exists: false } },
            { endDate: null },
            { endDate: { $gte: now } },
          ],
        },
      ],
    });
    res.send(promo || null);
  } catch (error) {
    res.status(500).send({ message: "Failed to load promotion" });
  }
});

// Admin only: list all promotions
app.get(
  "/api/promotions",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const list = await promotionsCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();
      res.send(list);
    } catch (error) {
      res.status(500).send({ message: "Failed to load promotions" });
    }
  }
);

// Admin only: create a promotion
app.post(
  "/api/promotions",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const promo = {
        title: req.body.title || "Special Offer",
        message: req.body.message || "",
        imageUrl: req.body.imageUrl || "",
        ctaText: req.body.ctaText || "Learn more",
        ctaLink: req.body.ctaLink || "",
        active: req.body.active !== false,
        startDate: req.body.startDate ? new Date(req.body.startDate) : null,
        endDate: req.body.endDate ? new Date(req.body.endDate) : null,
        createdAt: new Date(),
      };
      const result = await promotionsCollection.insertOne(promo);
      res.send({ message: "Promotion created", promotion: promo, result });
    } catch (error) {
      res.status(500).send({ message: "Failed to create promotion" });
    }
  }
);

// Admin only: update a promotion
app.put(
  "/api/promotions/:id",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const update = {};
      [
        "title",
        "message",
        "imageUrl",
        "ctaText",
        "ctaLink",
        "active",
        "startDate",
        "endDate",
      ].forEach((k) => {
        if (req.body[k] !== undefined) {
          update[k] =
            k === "startDate" || k === "endDate"
              ? req.body[k]
                ? new Date(req.body[k])
                : null
              : req.body[k];
        }
      });
      const result = await promotionsCollection.updateOne(
        { _id: new (await import("mongodb")).ObjectId(id) },
        { $set: update }
      );
      res.send({ message: "Promotion updated", result });
    } catch (error) {
      res.status(500).send({ message: "Failed to update promotion" });
    }
  }
);

// Admin only: delete a promotion
app.delete(
  "/api/promotions/:id",
  ensureDB,
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const result = await promotionsCollection.deleteOne({
        _id: new (await import("mongodb")).ObjectId(id),
      });
      res.send({ message: "Promotion deleted", result });
    } catch (error) {
      res.status(500).send({ message: "Failed to delete promotion" });
    }
  }
);

// Health check
app.get("/health", (req, res) => {
  res.send({ status: "OK", timestamp: new Date() });
});

// Root route
app.get("/", (req, res) => {
  res.send("Lumora Server is running");
});

// Start server locally
if (process.env.NODE_ENV !== "production") {
  app.listen(port, () => {
    console.log(`Lumora Server is running on port ${port}`);
  });
}

// Export for Vercel serverless
export default app;
