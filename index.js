const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { verifyJWT } = require("./middleware/verifyJWT");

require("dotenv").config();

if (!process.env.JWT_SECRET_KEY) {
  throw new Error("JWT_SECRET_KEY must be set");
}

// Only the project ID is needed to verify Firebase ID tokens.
initializeApp({ projectId: process.env.FIREBASE_PROJECT_ID });

const app = express();
app.use(cors());
app.use(express.json());

const port = process.env.PORT || 5000;

app.get("/", (req, res) => {
  res.send("DD Property Server is running");
});

// Issue an API token only for a user who proves their identity with a
// Firebase ID token. The token payload is built server-side so clients
// cannot choose their own email or inject extra claims.
app.post("/jwt", async (req, res) => {
  const { idToken } = req.body || {};
  if (typeof idToken !== "string" || !idToken) {
    return res
      .status(400)
      .send({ error: true, message: "idToken is required" });
  }
  try {
    const decoded = await getAuth().verifyIdToken(idToken);
    if (!decoded.email) {
      return res
        .status(401)
        .send({ error: true, message: "Unauthorized Access" });
    }
    const token = jwt.sign(
      { email: decoded.email },
      process.env.JWT_SECRET_KEY,
      {
        algorithm: "HS256",
        expiresIn: "1h",
      },
    );
    res.send({ token });
  } catch (err) {
    res.status(401).send({ error: true, message: "Unauthorized Access" });
  }
});

// Payment API
app.post("/create-payment-intent", verifyJWT, async (req, res) => {
  try {
    const { price } = req.body || {};
    const amount = parseInt(price) * 100;
    if (!Number.isInteger(amount) || amount <= 0) {
      return res.status(400).send({ error: true, message: "Invalid price" });
    }
    const paymentIntent = await stripe.paymentIntents.create({
      amount: amount,
      currency: "usd",
      payment_method_types: ["card"],
    });

    res.send({
      clientSecret: paymentIntent.client_secret,
    });
  } catch (err) {
    // Without this, a thrown error becomes an unhandled rejection that
    // crashes the whole process.
    console.error(err);
    res.status(500).send({ error: true, message: "Payment failed" });
  }
});

const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const uri = process.env.MONGODB_URL;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    client.connect();

    const database = client.db("ddpropertyDB");
    const users = database.collection("users");

    const verifyAdmin = async (req, res, next) => {
      const email = req.decoded.email;
      const query = { email: email };
      const user = await users.findOne(query);
      if (user?.role !== "admin") {
        return res
          .status(403)
          .send({ error: true, message: "forbidden message" });
      }
      next();
    };

    app.get("/users", verifyJWT, verifyAdmin, async (req, res) => {
      const cursor = users.find();
      const result = await cursor.toArray();
      res.send(result);
    });

    // A user may read their own record; admins may read anyone's.
    app.get("/users/:userEmail", verifyJWT, async (req, res) => {
      const email = req.params.userEmail;
      if (email !== req.decoded.email) {
        const requester = await users.findOne({ email: req.decoded.email });
        if (requester?.role !== "admin") {
          return res
            .status(403)
            .send({ error: true, message: "forbidden message" });
        }
      }
      const result = await users.findOne({ email: email });
      res.send(result);
    });

    // Create the signed-in user's own record. Only known profile fields are
    // accepted; email comes from the verified token and role is always set
    // by the server, so a client cannot register itself as an admin.
    app.post("/user", verifyJWT, async (req, res) => {
      const body = req.body || {};
      const pick = (key) =>
        typeof body[key] === "string" ? body[key].slice(0, 500) : "";
      const user = {
        name: pick("name"),
        email: req.decoded.email,
        photoURL: pick("photoURL"),
        address: pick("address"),
        gender: pick("gender"),
        phoneNumber: pick("phoneNumber"),
        role: "student",
      };
      const result = await users.updateOne(
        { email: user.email },
        { $setOnInsert: user },
        { upsert: true },
      );
      res.send(result);
    });

    // Send a ping to confirm a successful connection
    await client.db("admin").command({ ping: 1 });
    console.log("Successfully connected to MongoDB!");
  } finally {
    // Ensures that the client will close when you finish/error
    // await client.close();
  }
}
run().catch(console.dir);

app.listen(port, () => {
  console.log(`DD Property Server listening on port ${port}`);
});
