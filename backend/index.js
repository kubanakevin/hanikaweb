const express = require("express");
const cors = require("cors");
const mysql = require("mysql2");
const bodyParser = require("body-parser");
const session = require("express-session");
const path = require("path");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer"); // Add this
require("dotenv").config();

const app = express();

// ----------- MIDDLEWARE -----------
app.use(cors({
  origin: process.env.CORS_ORIGIN || "http://localhost:5173",
  methods: ["GET", "POST", "PUT", "DELETE"],
  credentials: true
}));

app.use(bodyParser.json());
app.use(express.json());

app.use(session({
  secret: process.env.SESSION_SECRET || "haip-secret-key-2024",
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 24 * 60 * 60 * 1000,
    secure: false,
    sameSite: "lax"
  }
}));

// ----------- MULTER CONFIGURATION -----------
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, path.join(__dirname, "uploads"));
  },
  filename: (req, file, cb) => {
    const unique = Date.now() + "-" + Math.round(Math.random() * 1e9);
    cb(null, "file-" + unique + path.extname(file.originalname));
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: 10 * 1024 * 1024 // 10MB (change if needed)
  }
});

// module.exports = upload;

// ----------- DATABASE (MYSQL POOL) -----------
const db = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASS || "",
  database: process.env.DB_NAME || "haip_db",
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// Test pool connection
db.getConnection((err, conn) => {
  if (err) {
    console.error("MySQL Pool connection failed:", err);
    process.exit(1);
  }
  console.log("Connected to Hanika (Haip) database (POOL)");
  conn.release();
});

app.locals.db = db;

// ----------- EMAIL CONFIGURATION -----------
// Create reusable transporter object using the default SMTP transport
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// Verify connection configuration
transporter.verify(function (error, success) {
  if (error) {
    // console.log("Email server connection error:", error);
  } else {
    // console.log("Email server is ready to send messages");
  }
});


// ----------- STATIC FOLDER -----------
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

// ----------- AUTHENTICATION ENDPOINTS -----------

// Student Login Endpoint
app.post("/api/student/login", async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({
      success: false,
      message: "Email and password are required"
    });
  }

  try {
    const query = `
      SELECT * FROM users
      WHERE (email = ? OR email LIKE ?)
      AND role IN ('student', 'admin', 'lecturer')
      LIMIT 1
    `;

    const searchEmail = email.includes("@") ? email : `%${email}%`;

    db.query(query, [email, searchEmail], async (err, results) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (results.length === 0) {
        return res.status(401).json({
          success: false,
          message: "Invalid email or password"
        });
      }

      const user = results[0];

      // 🔐 CHECK ACCOUNT STATUS FIRST
      if (user.status !== "active") {
        return res.status(403).json({
          success: false,
          message:
            "Your account is not active. Please contact the administrator for support."
        });
      }

      // 🔐 VERIFY PASSWORD
      const isPasswordValid = await bcrypt.compare(password, user.password);

      if (!isPasswordValid) {
        return res.status(401).json({
          success: false,
          message: "Invalid email or password"
        });
      }

      // 🕒 Update last login
      const updateQuery = "UPDATE users SET last_login = NOW() WHERE id = ?";
      db.query(updateQuery, [user.id]);

      // 🧠 Create session
      req.session.user = {
        id: user.id,
        full_name: user.full_name,
        email: user.email,
        role: user.role,
        status: user.status
      };

      req.session.save(err => {
        if (err) {
          console.error("Session save error:", err);
          return res.status(500).json({
            success: false,
            message: "Session error"
          });
        }

        return res.json({
          success: true,
          message: "Login successful",
          user: {
            id: user.id,
            full_name: user.full_name,
            email: user.email,
            role: user.role,
            status: user.status
          },
          redirectTo: "/student/dashboard"
        });
      });
    });

  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});


// Logout Endpoint
app.post("/api/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({
        success: false,
        message: "Logout failed"
      });
    }
    res.clearCookie("connect.sid");
    res.json({
      success: true,
      message: "Logged out successfully"
    });
  });
});

// Get Current User
app.get("/api/current-user", (req, res) => {
  if (req.session.user) {
    res.json({
      success: true,
      user: req.session.user
    });
  } else {
    res.json({
      success: false,
      user: null
    });
  }
});



// ----------- STUDENT REGISTRATION ENDPOINT WITH EMAIL -----------

app.post('/api/studentportal/registration', async (req, res) => {
  const { full_name, email, password, confirm_password, faculty_id } = req.body;

  // Validation
  if (!full_name || !email || !password || !confirm_password) {
    return res.status(400).json({
      success: false,
      message: "All fields are required"
    });
  }

  if (password !== confirm_password) {
    return res.status(400).json({
      success: false,
      message: "Passwords do not match"
    });
  }

  if (password.length < 6) {
    return res.status(400).json({
      success: false,
      message: "Password must be at least 6 characters"
    });
  }

  // Email validation
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid email address"
    });
  }

  // Full name validation
  if (full_name.length < 2) {
    return res.status(400).json({
      success: false,
      message: "Full name must be at least 2 characters"
    });
  }

  // Validate faculty_id if provided
  if (faculty_id) {
    try {
      const facultyCheckQuery = "SELECT id, full_name, email FROM faculty WHERE id = ? AND status = 'active'";
      db.query(facultyCheckQuery, [faculty_id], (err, facultyResults) => {
        if (err) {
          console.error("Faculty check error:", err);
          return res.status(500).json({
            success: false,
            message: "Error validating faculty selection"
          });
        }

        if (facultyResults.length === 0) {
          return res.status(400).json({
            success: false,
            message: "Selected faculty member is not available"
          });
        }

        // Continue with registration
        processRegistration(facultyResults[0]);
      });
    } catch (error) {
      console.error("Faculty validation error:", error);
      return res.status(500).json({
        success: false,
        message: "Internal server error"
      });
    }
  } else {
    // No faculty selected, continue with registration
    processRegistration(null);
  }

  async function processRegistration(facultyInfo) {
    try {
      // Check if email already exists in users table
      const checkEmailQuery = "SELECT id FROM users WHERE email = ?";

      db.query(checkEmailQuery, [email], async (err, emailResults) => {
        if (err) {
          console.error("Database error checking email:", err);
          return res.status(500).json({
            success: false,
            message: "Database error during registration"
          });
        }

        if (emailResults.length > 0) {
          return res.status(400).json({
            success: false,
            message: "Email already registered. Please use a different email or login."
          });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Insert new student into users table
        const insertQuery = `
          INSERT INTO users (full_name, email, password, role, faculty_id, status, created_at) 
          VALUES (?, ?, ?, 'student', ?, 'inactive', NOW())
        `;

        db.query(insertQuery, [full_name, email, hashedPassword, faculty_id || null], async (err, result) => {
          if (err) {
            console.error("Registration database error:", err);
            return res.status(500).json({
              success: false,
              message: "Failed to create account. Please try again."
            });
          }

          const newUserId = result.insertId;

          // SEND WELCOME EMAIL TO STUDENT
          try {
            const studentMailOptions = {
              from: `"HAIP Student Portal" <${process.env.EMAIL_USER}>`,
              to: email,
              subject: "Welcome to HAIP Student Portal - Registration Successful",
              html: `
                <!DOCTYPE html>
                <html>
                <head>
                  <meta charset="UTF-8">
                  <meta name="viewport" content="width=device-width, initial-scale=1.0">
                  <style>
                    body {
                      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                      line-height: 1.6;
                      color: #333;
                      margin: 0;
                      padding: 0;
                    }
                    .container {
                      max-width: 600px;
                      margin: 0 auto;
                      background: #ffffff;
                    }
                    .header {
                      background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                      color: white;
                      padding: 30px 20px;
                      text-align: center;
                    }
                    .header h1 {
                      margin: 0;
                      font-size: 28px;
                      font-weight: 600;
                    }
                    .header p {
                      margin: 10px 0 0;
                      opacity: 0.9;
                      font-size: 16px;
                    }
                    .content {
                      padding: 30px 20px;
                      background: #f9f9f9;
                    }
                    .welcome-box {
                      background: white;
                      padding: 25px;
                      border-radius: 10px;
                      box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                      border-left: 4px solid #4a0a6e;
                    }
                    .greeting {
                      font-size: 20px;
                      color: #4a0a6e;
                      margin-bottom: 20px;
                      font-weight: 600;
                    }
                    .credentials {
                      background: #f0f0f0;
                      padding: 15px;
                      border-radius: 8px;
                      margin: 20px 0;
                    }
                    .credentials p {
                      margin: 5px 0;
                    }
                    .button {
                      display: inline-block;
                      padding: 12px 30px;
                      background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                      color: white;
                      text-decoration: none;
                      border-radius: 25px;
                      font-weight: 600;
                      margin: 20px 0;
                    }
                    .footer {
                      background: #333;
                      color: white;
                      padding: 20px;
                      text-align: center;
                      font-size: 14px;
                    }
                    .footer a {
                      color: #ffd700;
                      text-decoration: none;
                    }
                    .info-grid {
                      display: grid;
                      grid-template-columns: 1fr 1fr;
                      gap: 15px;
                      margin: 20px 0;
                    }
                    .info-item {
                      background: #f8f9fa;
                      padding: 10px;
                      border-radius: 5px;
                    }
                    .info-label {
                      font-weight: 600;
                      color: #4a0a6e;
                      font-size: 12px;
                      text-transform: uppercase;
                    }
                    .info-value {
                      font-size: 14px;
                      color: #333;
                    }
                  </style>
                </head>
                <body>
                  <div class="container">
                    <div class="header">
                      <h1>🎓 Welcome to HAIP Student Portal</h1>
                      <p>Your academic journey begins here</p>
                    </div>
                    
                    <div class="content">
                      <div class="welcome-box">
                        <div class="greeting">
                          Dear ${full_name},
                        </div>
                        
                        <p>Congratulations! Your student account has been successfully created on the HAIP Student Portal. We're excited to have you on board!</p>
                        
                        <div class="credentials">
                          <h3 style="margin-top: 0; color: #4a0a6e;">Account Details:</h3>
                          <p><strong>Full Name:</strong> ${full_name}</p>
                          <p><strong>Email:</strong> ${email}</p>
                          <p><strong>Account Status:</strong> <span style="color: #ffc107; font-weight: 600;">Inactive (Pending Approval)</span></p>
                          <p><strong>Registration Date:</strong> ${new Date().toLocaleDateString()}</p>
                        </div>

                        ${facultyInfo ? `
                        <div class="info-grid">
                          <div class="info-item">
                            <div class="info-label">Assigned Faculty</div>
                            <div class="info-value">${facultyInfo.full_name}</div>
                          </div>
                          <div class="info-item">
                            <div class="info-label">Faculty Email</div>
                            <div class="info-value">${facultyInfo.email || 'Not available'}</div>
                          </div>
                        </div>
                        ` : ''}

                        <h3 style="color: #4a0a6e;">Next Steps:</h3>
                        <ol style="margin-bottom: 20px;">
                          <li>Wait for your account to be activated by the administrator</li>
                          <li>Once activated, you can login to access your dashboard</li>
                          <li>Complete your profile information</li>
                          <li>Access course materials and resources</li>
                        </ol>

                        <div style="text-align: center;">
                          <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/login" class="button">
                            Go to Login Page
                          </a>
                        </div>

                        <p style="margin-top: 20px; font-size: 14px; color: #666;">
                          <strong>Important:</strong> Your account is currently inactive. You will receive another email once your account has been approved by the administrator.
                        </p>
                      </div>
                    </div>
                    
                    <div class="footer">
                      <p>© ${new Date().getFullYear()} HAIP Student Portal. All rights reserved.</p>
                      <p>This is an automated message, please do not reply directly to this email.</p>
                      <p>
                        <a href="#">About Us</a> | 
                        <a href="#">Contact Support</a> | 
                        <a href="#">Privacy Policy</a>
                      </p>
                    </div>
                  </div>
                </body>
                </html>
              `,
              // Plain text version
              text: `
Welcome to HAIP Student Portal!

Dear ${full_name},

Congratulations! Your student account has been successfully created on the HAIP Student Portal.

Account Details:
- Full Name: ${full_name}
- Email: ${email}
- Account Status: Inactive (Pending Approval)
- Registration Date: ${new Date().toLocaleDateString()}

${facultyInfo ? `Assigned Faculty: ${facultyInfo.full_name}` : ''}

Next Steps:
1. Wait for your account to be activated by the administrator
2. Once activated, login to access your dashboard
3. Complete your profile information
4. Access course materials and resources

Login URL: ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/login

Important: Your account is currently inactive. You will receive another email once your account has been approved.

Best regards,
HAIP Student Portal Team
              `
            };

            await transporter.sendMail(studentMailOptions);
            // console.log(`Welcome email sent to ${email}`);

            // If faculty is assigned, also notify the faculty
            if (facultyInfo && facultyInfo.email) {
              const facultyMailOptions = {
                from: `"HAIP Student Portal" <${process.env.EMAIL_USER}>`,
                to: facultyInfo.email,
                subject: "New Student Assigned to You - HAIP Portal",
                html: `
                  <!DOCTYPE html>
                  <html>
                  <head>
                    <style>
                      body { font-family: Arial, sans-serif; line-height: 1.6; }
                      .container { max-width: 600px; margin: 0 auto; }
                      .header { background: #4a0a6e; color: white; padding: 20px; text-align: center; }
                      .content { padding: 20px; background: #f9f9f9; }
                    </style>
                  </head>
                  <body>
                    <div class="container">
                      <div class="header">
                        <h2>New Student Assignment</h2>
                      </div>
                      <div class="content">
                        <p>Dear ${facultyInfo.full_name},</p>
                        <p>A new student has been assigned to you on the HAIP Student Portal.</p>
                        
                        <h3>Student Details:</h3>
                        <p><strong>Name:</strong> ${full_name}</p>
                        <p><strong>Email:</strong> ${email}</p>
                        <p><strong>Registration Date:</strong> ${new Date().toLocaleDateString()}</p>
                        
                        <p>Please log in to the portal to view more details and manage your students.</p>
                        
                        <p>Best regards,<br>HAIP Administration</p>
                      </div>
                    </div>
                  </body>
                  </html>
                `
              };

              await transporter.sendMail(facultyMailOptions);
              // console.log(`Notification email sent to faculty: ${facultyInfo.email}`);
            }
          } catch (emailErr) {
            console.error("Error sending welcome email:", emailErr);
            // Don't fail registration if email fails, just log it
          }

          // Create session
          req.session.user = {
            id: newUserId,
            full_name: full_name,
            email: email,
            role: 'student',
            faculty_id: faculty_id || null,
            status: 'inactive'
          };

          req.session.save((saveErr) => {
            if (saveErr) {
              console.error("Session save error:", saveErr);
              // Still return success since account was created
              return res.json({
                success: true,
                message: "Account created successfully! Please check your email for confirmation and wait for admin approval.",
                user: {
                  id: newUserId,
                  full_name: full_name,
                  email: email,
                  role: 'student',
                  faculty_id: faculty_id || null,
                  status: 'inactive'
                },
                redirectTo: "/student/login",
                emailSent: !emailErr
              });
            }

            // Get the newly created user for response
            const getUserQuery = "SELECT * FROM users WHERE id = ?";
            db.query(getUserQuery, [newUserId], (getErr, userResults) => {
              if (getErr || userResults.length === 0) {
                // Still return success with basic info
                return res.json({
                  success: true,
                  message: "Registration successful! Please check your email for confirmation.",
                  user: {
                    id: newUserId,
                    full_name: full_name,
                    email: email,
                    role: 'student',
                    faculty_id: faculty_id || null,
                    status: 'inactive'
                  },
                  redirectTo: "/student/login",
                  emailSent: true
                });
              }

              const newUser = userResults[0];

              res.json({
                success: true,
                message: "Registration successful! Please check your email for confirmation.",
                user: {
                  id: newUser.id,
                  full_name: newUser.full_name,
                  email: newUser.email,
                  role: newUser.role,
                  faculty_id: newUser.faculty_id,
                  status: newUser.status
                },
                redirectTo: "/student/login",
                emailSent: true
              });
            });
          });
        });
      });
    } catch (error) {
      console.error("Registration error:", error);
      res.status(500).json({
        success: false,
        message: "Internal server error during registration"
      });
    }
  }
});

// Optional: Add email verification endpoint
app.post('/api/studentportal/resend-verification', async (req, res) => {
  const { email } = req.body;

  if (!email) {
    return res.status(400).json({
      success: false,
      message: "Email is required"
    });
  }

  try {
    // Get user details
    const getUserQuery = "SELECT * FROM users WHERE email = ? AND role = 'student'";
    db.query(getUserQuery, [email], async (err, results) => {
      if (err || results.length === 0) {
        return res.status(404).json({
          success: false,
          message: "User not found"
        });
      }

      const user = results[0];

      // Resend welcome email
      const mailOptions = {
        from: `"HAIP Student Portal" <${process.env.EMAIL_USER}>`,
        to: email,
        subject: "Welcome to HAIP Student Portal - Account Information",
        html: `
          <h2>Welcome ${user.full_name}!</h2>
          <p>Your student account details:</p>
          <p><strong>Email:</strong> ${user.email}</p>
          <p><strong>Status:</strong> ${user.status}</p>
          <p>Login at: ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/login</p>
        `
      };

      await transporter.sendMail(mailOptions);

      res.json({
        success: true,
        message: "Verification email resent successfully"
      });
    });
  } catch (error) {
    console.error("Error resending email:", error);
    res.status(500).json({
      success: false,
      message: "Failed to resend email"
    });
  }
});

// Add this to your existing backend routes
app.get('/api/faculty', (req, res) => {
  const sql = `
    SELECT id, full_name, email, phone, position, department, qualification, bio, profile_image, status
    FROM faculty 
    WHERE status = 'active'
    ORDER BY full_name ASC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Faculty fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// Check Email Availability
app.post('/api/studentportal/check-email', (req, res) => {
  const { email } = req.body;

  if (!email) {
    return res.status(400).json({
      success: false,
      message: "Email is required"
    });
  }

  // Email validation
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return res.json({
      success: false,
      isAvailable: false,
      message: "Invalid email format"
    });
  }

  const query = "SELECT id FROM users WHERE email = ?";

  db.query(query, [email], (err, results) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    const isAvailable = results.length === 0;

    res.json({
      success: true,
      isAvailable: isAvailable,
      message: isAvailable ? "Email is available" : "Email already registered"
    });
  });
});

// Staff Login Endpoint (for staff, accountant, admin roles)
app.post('/api/staff/login', async (req, res) => {
  const { email, password, staffType } = req.body;

  // console.log("Staff login attempt:", { email, staffType });

  // Validation
  if (!email || !password) {
    return res.status(400).json({
      success: false,
      message: "Email and password are required"
    });
  }

  try {
    // Check if user exists in users table with allowed roles
    const allowedRoles = ['lecturer', 'accountant', 'admin'];
    const userQuery = `
      SELECT * FROM users 
      WHERE email = ? 
      AND role IN (?)
    `;

    db.query(userQuery, [email, allowedRoles], async (err, userResults) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error during login"
        });
      }

      if (userResults.length === 0) {
        return res.status(401).json({
          success: false,
          message: "Access denied. Invalid credentials or insufficient permissions."
        });
      }

      const user = userResults[0];

      // Verify password
      const isValidPassword = await bcrypt.compare(password, user.password);

      if (!isValidPassword) {
        return res.status(401).json({
          success: false,
          message: "Access denied. Invalid credentials or insufficient permissions."
        });
      }

      // Check user status
      if (user.status !== 'active') {
        return res.status(403).json({
          success: false,
          message: "Your account is not active. Please contact administrator."
        });
      }

      // Check if staffType matches user role
      if (staffType && user.role !== staffType) {
        return res.status(403).json({
          success: false,
          message: `Please use ${user.role} login instead.`
        });
      }

      // Update last login
      const updateLoginQuery = "UPDATE users SET last_login = NOW() WHERE id = ?";
      db.query(updateLoginQuery, [user.id], (updateErr) => {
        if (updateErr) {
          console.error("Error updating last login:", updateErr);
        }

        // Create session
        req.session.user = {
          id: user.id,
          full_name: user.full_name,
          email: user.email,
          role: user.role,
          status: user.status,
          last_login: user.last_login
        };

        // Determine redirect path based on role
        let redirectPath = "/lecturer/dashboard";
        switch (user.role) {
          case 'accountant':
            redirectPath = "/accountant/dashboard";
            break;
          case 'admin':
            redirectPath = "/admin/dashboard";
            break;
          case 'lecturer':
          default:
            redirectPath = "/lecturer/dashboard";
        }

        return res.json({
          success: true,
          message: `Login successful! Welcome ${user.full_name}`,
          user: {
            id: user.id,
            full_name: user.full_name,
            email: user.email,
            role: user.role,
            status: user.status,
            last_login: user.last_login
          },
          redirectTo: redirectPath
        });
      });
    });

  } catch (error) {
    console.error("Staff login error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error during login"
    });
  }
});

// Check if user has staff access
app.get('/api/staff/check-access', (req, res) => {
  if (!req.session.user) {
    return res.json({
      success: false,
      hasAccess: false,
      message: "Not logged in"
    });
  }

  const allowedRoles = ['staff', 'accountant', 'admin'];
  const user = req.session.user;

  const hasAccess = allowedRoles.includes(user.role);

  res.json({
    success: true,
    hasAccess: hasAccess,
    user: hasAccess ? user : null,
    message: hasAccess ? "User has staff access" : "Access denied"
  });
});


app.post('/api/elearning/login', async (req, res) => {
  const { email, password, userType } = req.body;

  // console.log("E-Learning login attempt:", { email, userType });

  // Validation
  if (!email || !password) {
    return res.status(400).json({
      success: false,
      message: "Email and password are required"
    });
  }

  try {
    // Check if user exists in users table
    const userQuery = "SELECT * FROM users WHERE email = ? OR email LIKE ?";

    db.query(userQuery, [email, `%${email}%`], async (err, userResults) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error during login"
        });
      }

      if (userResults.length === 0) {
        return res.status(401).json({
          success: false,
          message: "Invalid email or password"
        });
      }

      const user = userResults[0];

      // Verify password
      const isValidPassword = await bcrypt.compare(password, user.password);

      if (!isValidPassword) {
        return res.status(401).json({
          success: false,
          message: "Invalid email or password"
        });
      }

      // Check user status
      if (user.status !== 'active') {
        return res.status(403).json({
          success: false,
          message: "Your account is not active. Please contact administrator."
        });
      }

      // Update last login
      const updateLoginQuery = "UPDATE users SET last_login = NOW() WHERE id = ?";
      db.query(updateLoginQuery, [user.id], (updateErr) => {
        if (updateErr) {
          console.error("Error updating last login:", updateErr);
        }

        // For STUDENT users, check if they're registered in students table
        if (user.role === 'student') {
          const studentQuery = `
            SELECT s.*, u.full_name, u.email 
            FROM students s 
            JOIN users u ON s.user_id = u.id 
            WHERE u.id = ? AND u.email = ?
          `;

          db.query(studentQuery, [user.id, email], (studentErr, studentResults) => {
            if (studentErr) {
              console.error("Database error checking student registration:", studentErr);
              // Even if error, still login but mark as requiring registration
              req.session.user = {
                id: user.id,
                full_name: user.full_name,
                email: user.email,
                role: user.role,
                status: user.status,
                registration_complete: false
              };

              return res.json({
                success: true,
                message: "Login successful. Please complete your student profile.",
                user: {
                  id: user.id,
                  full_name: user.full_name,
                  email: user.email,
                  role: user.role,
                  status: user.status,
                  registration_complete: false
                },
                redirectTo: "/elearning/student/elearningregistration",
                requiresRegistration: true
              });
            }

            // If student is NOT registered in students table
            if (studentResults.length === 0) {
              req.session.user = {
                id: user.id,
                full_name: user.full_name,
                email: user.email,
                role: user.role,
                status: user.status,
                registration_complete: false
              };

              return res.json({
                success: true,
                message: "Login successful. Please complete your student profile.",
                user: {
                  id: user.id,
                  full_name: user.full_name,
                  email: user.email,
                  role: user.role,
                  status: user.status,
                  registration_complete: false
                },
                redirectTo: "/elearning/student/elearningregistration",
                requiresRegistration: true
              });
            }

            // Student is registered in students table
            const studentData = studentResults[0];

            req.session.user = {
              id: user.id,
              full_name: user.full_name,
              email: user.email,
              role: user.role,
              status: user.status,
              student_id: studentData.id,
              registration_number: studentData.registration_number,
              program: studentData.program,
              level: studentData.level,
              registration_complete: true
            };

            return res.json({
              success: true,
              message: "Login successful!",
              user: {
                id: user.id,
                full_name: user.full_name,
                email: user.email,
                role: user.role,
                status: user.status,
                student_id: studentData.id,
                registration_number: studentData.registration_number,
                program: studentData.program,
                level: studentData.level,
                registration_complete: true
              },
              redirectTo: "/elearning/student/dashboard"
            });
          });
        } else {
          // For NON-STUDENT users (lecturer/admin), DIRECT LOGIN WITHOUT REGISTRATION
          // Get additional info if available, but not required
          if (user.role === 'lecturer') {
            const lecturerQuery = `
              SELECT i.*, u.full_name, u.email 
              FROM lecturers i 
              JOIN users u ON i.user_id = u.id 
              WHERE u.id = ?
            `;

            db.query(lecturerQuery, [user.id], (lecturerErr, lecturerResults) => {
              if (!lecturerErr && lecturerResults.length > 0) {
                const lecturerData = lecturerResults[0];

                req.session.user = {
                  id: user.id,
                  full_name: user.full_name,
                  email: user.email,
                  role: user.role,
                  status: user.status,
                  lecturer_id: lecturerData.id,
                  staff_id: lecturerData.staff_id || '',
                  department: lecturerData.department || '',
                  registration_complete: true
                };

                return res.json({
                  success: true,
                  message: "Login successful! Welcome to lecturer Dashboard.",
                  user: {
                    id: user.id,
                    full_name: user.full_name,
                    email: user.email,
                    role: user.role,
                    status: user.status,
                    lecturer_id: lecturerData.id,
                    staff_id: lecturerData.staff_id || '',
                    department: lecturerData.department || '',
                    registration_complete: true
                  },
                  redirectTo: "/elearning/lecturer/dashboard"
                });
              } else {
                req.session.user = {
                  id: user.id,
                  full_name: user.full_name,
                  email: user.email,
                  role: user.role,
                  status: user.status,
                  registration_complete: true // lecturers don't need registration
                };

                return res.json({
                  success: true,
                  message: "Login successful! Welcome to lecturer Dashboard.",
                  user: {
                    id: user.id,
                    full_name: user.full_name,
                    email: user.email,
                    role: user.role,
                    status: user.status,
                    registration_complete: true
                  },
                  redirectTo: "/elearning/lecturer/dashboard"
                });
              }
            });
          } else if (user.role === 'admin') {
            // Admin users - DIRECT LOGIN
            req.session.user = {
              id: user.id,
              full_name: user.full_name,
              email: user.email,
              role: user.role,
              status: user.status,
              registration_complete: true // Admins don't need registration
            };

            return res.json({
              success: true,
              message: "Login successful! Welcome to Admin Dashboard.",
              user: {
                id: user.id,
                full_name: user.full_name,
                email: user.email,
                role: user.role,
                status: user.status,
                registration_complete: true
              },
              redirectTo: "/elearning/admin/dashboard"
            });
          } else {
            // For any other role (e.g., 'staff', 'moderator') - DIRECT LOGIN
            req.session.user = {
              id: user.id,
              full_name: user.full_name,
              email: user.email,
              role: user.role,
              status: user.status,
              registration_complete: true
            };

            return res.json({
              success: true,
              message: "Login successful!",
              user: {
                id: user.id,
                full_name: user.full_name,
                email: user.email,
                role: user.role,
                status: user.status,
                registration_complete: true
              },
              redirectTo: "/elearning/student/dashboard"
            });
          }
        }
      });
    });

  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error during login"
    });
  }
});

// Student Registration Endpoint (for existing users in users table)
app.post('/api/elearning/student/register', async (req, res) => {
  // Check if user is logged in
  if (!req.session.user) {
    return res.status(401).json({
      success: false,
      message: "Authentication required. Please login first."
    });
  }

  const user = req.session.user;
  const {
    registration_number,
    faculty_id, // Changed from program to faculty_id
    level,
    year_of_study,
    phone,
    address,
    date_of_birth,
    gender,
    emergency_contact
  } = req.body;

  // console.log("Student registration attempt for:", user.email);

  // Validation - changed program to faculty_id
  if (!registration_number || !faculty_id || !level) {
    return res.status(400).json({
      success: false,
      message: "Registration number, faculty, and level are required"
    });
  }

  // Check if user is a student
  if (user.role !== 'student') {
    return res.status(403).json({
      success: false,
      message: "Only students can complete student registration"
    });
  }

  try {
    // Check if student already exists in students table
    const checkStudentQuery = "SELECT id FROM students WHERE user_id = ?";

    db.query(checkStudentQuery, [user.id], async (err, results) => {
      if (err) {
        console.error("Database error checking student:", err);
        return res.status(500).json({
          success: false,
          message: "Database error during registration"
        });
      }

      // If student already exists
      if (results.length > 0) {
        return res.status(400).json({
          success: false,
          message: "Student profile already exists. You cannot register again."
        });
      }

      // Check if registration number already exists
      const checkRegQuery = "SELECT id FROM students WHERE registration_number = ?";

      db.query(checkRegQuery, [registration_number], async (regErr, regResults) => {
        if (regErr) {
          console.error("Database error checking registration number:", regErr);
          return res.status(500).json({
            success: false,
            message: "Database error during registration"
          });
        }

        if (regResults.length > 0) {
          return res.status(400).json({
            success: false,
            message: "Registration number already exists. Please use a different number."
          });
        }

        // Insert new student record - UPDATED with correct column names
        const insertQuery = `
          INSERT INTO students (
            user_id, registration_number, faculty_id, level, 
            year_of_study, phone, address, date_of_birth, 
            gender, emergency_contact, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
        `;

        db.query(insertQuery, [
          user.id,
          registration_number.toUpperCase(),
          faculty_id, // Changed from program to faculty_id
          level,
          year_of_study || null,
          phone || null,
          address || null,
          date_of_birth || null,
          gender || 'male',
          emergency_contact || null
        ], (insertErr, result) => {
          if (insertErr) {
            console.error("Registration database error:", insertErr);
            return res.status(500).json({
              success: false,
              message: "Failed to complete registration. Please try again."
            });
          }

          // Update user session
          req.session.user = {
            ...req.session.user,
            student_id: result.insertId,
            registration_number: registration_number.toUpperCase(),
            faculty_id: faculty_id, // Changed from program to faculty_id
            level,
            registration_complete: true
          };

          // Update user's last login
          const updateUserQuery = "UPDATE users SET last_login = NOW() WHERE id = ?";
          db.query(updateUserQuery, [user.id], (updateErr) => {
            if (updateErr) {
              console.error("Error updating last login:", updateErr);
            }

            res.json({
              success: true,
              message: "Student registration completed successfully!",
              student: {
                id: result.insertId,
                registration_number: registration_number.toUpperCase(),
                faculty_id: faculty_id, // Changed from program to faculty_id
                level,
                year_of_study,
                phone,
                address,
                date_of_birth,
                gender,
                emergency_contact
              },
              redirectTo: "/elearning/student/dashboard"
            });
          });
        });
      });
    });

  } catch (error) {
    console.error("Registration error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error during registration"
    });
  }
});

// Check student registration status - UPDATED query
app.get('/api/elearning/student/registration-status', (req, res) => {
  if (!req.session.user) {
    return res.json({
      success: false,
      registered: false,
      message: "Not logged in"
    });
  }

  const userId = req.session.user.id;

  const query = `
    SELECT s.*, u.full_name, u.email, f.full_name as faculty_name
    FROM students s 
    JOIN users u ON s.user_id = u.id 
    LEFT JOIN faculty f ON s.faculty_id = f.id
    WHERE s.user_id = ?
  `;

  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    const isRegistered = results.length > 0;

    res.json({
      success: true,
      registered: isRegistered,
      student: isRegistered ? results[0] : null,
      message: isRegistered ? "Student is registered" : "Student needs registration"
    });
  });
});

// NEW ENDPOINT: Get all faculties for dropdown
app.get('/api/elearning/faculties', (req, res) => {
  const query = "SELECT id, full_name as name, department FROM faculty WHERE status = 'active' ORDER BY full_name";

  db.query(query, (err, results) => {
    if (err) {
      console.error("Database error fetching faculties:", err);
      return res.status(500).json({
        success: false,
        message: "Failed to fetch faculties"
      });
    }

    res.json({
      success: true,
      faculties: results
    });
  });
});

// ----------- FORGOT PASSWORD ENDPOINTS -----------

// 1. Request password reset (send OTP to email)
app.post('/api/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) {
      return res.status(400).json({
        success: false,
        message: "Email is required"
      });
    }

    // Check if user exists
    const checkUserQuery = "SELECT id, full_name, email, role FROM users WHERE email = ?";
    db.query(checkUserQuery, [email], async (err, results) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error occurred"
        });
      }

      if (results.length === 0) {
        return res.status(404).json({
          success: false,
          message: "No account found with this email address"
        });
      }

      const user = results[0];

      // Generate a random 6-digit OTP
      const otp = Math.floor(100000 + Math.random() * 900000).toString();

      // Set expiration time (15 minutes from now)
      const expiresAt = new Date(Date.now() + 15 * 60 * 1000);

      // Store OTP in database
      const storeOtpQuery = `
        INSERT INTO password_resets (user_id, otp, expires_at, used, created_at)
        VALUES (?, ?, ?, false, NOW())
      `;

      db.query(storeOtpQuery, [user.id, otp, expiresAt], async (storeErr) => {
        if (storeErr) {
          console.error("Error storing OTP:", storeErr);
          return res.status(500).json({
            success: false,
            message: "Failed to process request"
          });
        }

        // Send OTP via email
        const mailOptions = {
          from: `"HAIP Portal Support" <${process.env.EMAIL_USER}>`,
          to: email,
          subject: "Password Reset Request - HAIP Portal",
          html: `
            <!DOCTYPE html>
            <html>
            <head>
              <meta charset="UTF-8">
              <meta name="viewport" content="width=device-width, initial-scale=1.0">
              <style>
                body {
                  font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                  line-height: 1.6;
                  color: #333;
                  margin: 0;
                  padding: 0;
                }
                .container {
                  max-width: 600px;
                  margin: 0 auto;
                  background: #ffffff;
                }
                .header {
                  background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                  color: white;
                  padding: 30px 20px;
                  text-align: center;
                }
                .header h1 {
                  margin: 0;
                  font-size: 28px;
                  font-weight: 600;
                }
                .header p {
                  margin: 10px 0 0;
                  opacity: 0.9;
                  font-size: 16px;
                }
                .content {
                  padding: 30px 20px;
                  background: #f9f9f9;
                }
                .otp-box {
                  background: white;
                  padding: 30px;
                  border-radius: 10px;
                  box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                  text-align: center;
                  border: 2px dashed #4a0a6e;
                }
                .otp-code {
                  font-size: 48px;
                  font-weight: 800;
                  color: #4a0a6e;
                  letter-spacing: 10px;
                  margin: 20px 0;
                  padding: 20px;
                  background: #f0e6ff;
                  border-radius: 10px;
                  font-family: monospace;
                }
                .warning {
                  background: #fff3cd;
                  border: 1px solid #ffeeba;
                  color: #856404;
                  padding: 15px;
                  border-radius: 5px;
                  margin: 20px 0;
                  font-size: 14px;
                }
                .user-details {
                  background: #f8f9fa;
                  padding: 15px;
                  border-radius: 8px;
                  margin: 20px 0;
                  text-align: left;
                }
                .button {
                  display: inline-block;
                  padding: 12px 30px;
                  background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                  color: white;
                  text-decoration: none;
                  border-radius: 25px;
                  font-weight: 600;
                  margin: 20px 0;
                }
                .footer {
                  background: #333;
                  color: white;
                  padding: 20px;
                  text-align: center;
                  font-size: 14px;
                }
                .footer a {
                  color: #ffd700;
                  text-decoration: none;
                }
              </style>
            </head>
            <body>
              <div class="container">
                <div class="header">
                  <h1>🔐 Password Reset Request</h1>
                  <p>HAIP Student Portal</p>
                </div>
                
                <div class="content">
                  <div class="otp-box">
                    <h2 style="color: #4a0a6e;">Hello ${user.full_name}!</h2>
                    
                    <p>We received a request to reset your password for your HAIP Portal account.</p>
                    
                    <div class="user-details">
                      <p><strong>Email:</strong> ${user.email}</p>
                      <p><strong>Role:</strong> ${user.role}</p>
                    </div>
                    
                    <p>Use the following OTP code to reset your password:</p>
                    
                    <div class="otp-code">
                      ${otp}
                    </div>
                    
                    <p>This code will expire in <strong>15 minutes</strong>.</p>
                    
                    <div class="warning">
                      <strong>⚠️ Security Notice:</strong> If you didn't request this password reset, please ignore this email or contact support immediately.
                    </div>
                    
                    <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/reset-password?email=${encodeURIComponent(email)}" class="button">
                      Reset Password Now
                    </a>
                    
                    <p style="margin-top: 20px; font-size: 14px; color: #666;">
                      Or copy and paste this link:<br>
                      ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/reset-password?email=${encodeURIComponent(email)}
                    </p>
                  </div>
                </div>
                
                <div class="footer">
                  <p>© ${new Date().getFullYear()} HAIP Portal. All rights reserved.</p>
                  <p>This is an automated message, please do not reply directly to this email.</p>
                  <p>
                    <a href="#">Contact Support</a> | 
                    <a href="#">Privacy Policy</a>
                  </p>
                </div>
              </div>
            </body>
            </html>
          `,
          text: `
Password Reset Request - HAIP Portal

Hello ${user.full_name},

We received a request to reset your password for your HAIP Portal account.

Your OTP Code is: ${otp}

This code will expire in 15 minutes.

If you didn't request this password reset, please ignore this email or contact support immediately.

Reset your password here: ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/reset-password?email=${encodeURIComponent(email)}

Best regards,
HAIP Portal Support
          `
        };

        await transporter.sendMail(mailOptions);

        res.json({
          success: true,
          message: "Password reset OTP has been sent to your email",
          email: email
        });
      });
    });
  } catch (error) {
    console.error("Forgot password error:", error);
    res.status(500).json({
      success: false,
      message: "Failed to process request"
    });
  }
});

// 2. Verify OTP and reset password
app.post('/api/reset-password', async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;

    if (!email || !otp || !newPassword) {
      return res.status(400).json({
        success: false,
        message: "Email, OTP, and new password are required"
      });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({
        success: false,
        message: "Password must be at least 6 characters"
      });
    }

    // Get user ID from email
    const getUserQuery = "SELECT id FROM users WHERE email = ?";
    db.query(getUserQuery, [email], async (err, userResults) => {
      if (err || userResults.length === 0) {
        return res.status(404).json({
          success: false,
          message: "User not found"
        });
      }

      const userId = userResults[0].id;

      // Verify OTP
      const verifyOtpQuery = `
        SELECT * FROM password_resets 
        WHERE user_id = ? AND otp = ? AND used = false AND expires_at > NOW()
        ORDER BY created_at DESC LIMIT 1
      `;

      db.query(verifyOtpQuery, [userId, otp], async (err, otpResults) => {
        if (err || otpResults.length === 0) {
          return res.status(400).json({
            success: false,
            message: "Invalid or expired OTP code"
          });
        }

        const resetRecord = otpResults[0];

        // Hash new password
        const hashedPassword = await bcrypt.hash(newPassword, 10);

        // Update user password
        const updatePasswordQuery = "UPDATE users SET password = ? WHERE id = ?";
        db.query(updatePasswordQuery, [hashedPassword, userId], async (updateErr) => {
          if (updateErr) {
            console.error("Password update error:", updateErr);
            return res.status(500).json({
              success: false,
              message: "Failed to update password"
            });
          }

          // Mark OTP as used
          const markUsedQuery = "UPDATE password_resets SET used = true WHERE id = ?";
          db.query(markUsedQuery, [resetRecord.id]);

          // Send confirmation email
          const confirmMailOptions = {
            from: `"HAIP Portal Security" <${process.env.EMAIL_USER}>`,
            to: email,
            subject: "Password Successfully Changed - HAIP Portal",
            html: `
              <!DOCTYPE html>
              <html>
              <head>
                <style>
                  body { font-family: Arial, sans-serif; }
                  .container { max-width: 600px; margin: 0 auto; }
                  .header { background: #4a0a6e; color: white; padding: 20px; text-align: center; }
                  .content { padding: 30px; background: #f9f9f9; }
                  .success-icon { color: #28a745; font-size: 48px; text-align: center; }
                  .footer { background: #333; color: white; padding: 20px; text-align: center; }
                </style>
              </head>
              <body>
                <div class="container">
                  <div class="header">
                    <h1>✅ Password Changed Successfully</h1>
                  </div>
                  <div class="content">
                    <div class="success-icon">✓</div>
                    <h2 style="text-align: center;">Your password has been changed!</h2>
                    <p>Your HAIP Portal account password was successfully changed.</p>
                    <p>If you did not make this change, please contact support immediately.</p>
                    <p style="text-align: center; margin-top: 30px;">
                      <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/login" 
                         style="background: #4a0a6e; color: white; padding: 12px 30px; text-decoration: none; border-radius: 5px;">
                        Go to Login
                      </a>
                    </p>
                  </div>
                  <div class="footer">
                    <p>© ${new Date().getFullYear()} HAIP Portal. All rights reserved.</p>
                  </div>
                </div>
              </body>
              </html>
            `
          };

          await transporter.sendMail(confirmMailOptions);

          res.json({
            success: true,
            message: "Password has been reset successfully"
          });
        });
      });
    });
  } catch (error) {
    console.error("Reset password error:", error);
    res.status(500).json({
      success: false,
      message: "Failed to reset password"
    });
  }
});

// 3. Resend OTP
app.post('/api/resend-otp', async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) {
      return res.status(400).json({
        success: false,
        message: "Email is required"
      });
    }

    // Get user
    const getUserQuery = "SELECT id, full_name FROM users WHERE email = ?";
    db.query(getUserQuery, [email], async (err, userResults) => {
      if (err || userResults.length === 0) {
        return res.status(404).json({
          success: false,
          message: "User not found"
        });
      }

      const user = userResults[0];

      // Mark old OTPs as used
      const invalidateOldQuery = "UPDATE password_resets SET used = true WHERE user_id = ? AND used = false";
      db.query(invalidateOldQuery, [user.id]);

      // Generate new OTP
      const otp = Math.floor(100000 + Math.random() * 900000).toString();
      const expiresAt = new Date(Date.now() + 15 * 60 * 1000);

      // Store new OTP
      const storeOtpQuery = `
        INSERT INTO password_resets (user_id, otp, expires_at, used, created_at)
        VALUES (?, ?, ?, false, NOW())
      `;

      db.query(storeOtpQuery, [user.id, otp, expiresAt], async (storeErr) => {
        if (storeErr) {
          return res.status(500).json({
            success: false,
            message: "Failed to generate new OTP"
          });
        }

        // Send new OTP email
        const mailOptions = {
          from: `"HAIP Portal Support" <${process.env.EMAIL_USER}>`,
          to: email,
          subject: "New OTP Code - HAIP Portal",
          html: `
            <h2>New OTP Code</h2>
            <p>Hello ${user.full_name},</p>
            <p>Your new OTP code is: <strong style="font-size: 24px;">${otp}</strong></p>
            <p>This code will expire in 15 minutes.</p>
            <p>If you didn't request this, please ignore this email.</p>
          `
        };

        await transporter.sendMail(mailOptions);

        res.json({
          success: true,
          message: "New OTP code has been sent to your email"
        });
      });
    });
  } catch (error) {
    console.error("Resend OTP error:", error);
    res.status(500).json({
      success: false,
      message: "Failed to resend OTP"
    });
  }
});

// ==================== TESTIMONIALS ADMIN ROUTES ====================

// Get all testimonials for admin (with status filter)
app.get('/api/admin/testimonials', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { status } = req.query;
  let sql = `
    SELECT 
      id,
      full_name,
      position,
      organization,
      photo,
      message,
      rating,
      status,
      DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM testimonials
  `;

  const params = [];
  if (status && status !== 'all') {
    sql += ` WHERE status = ?`;
    params.push(status);
  }

  sql += ` ORDER BY created_at DESC`;

  db.query(sql, params, (err, results) => {
    if (err) {
      console.error("Admin testimonials fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// Get single testimonial by ID
app.get('/api/admin/testimonials/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      id,
      full_name,
      position,
      organization,
      photo,
      message,
      rating,
      status
    FROM testimonials 
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Testimonial fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Testimonial not found"
      });
    }
    res.json(results[0]);
  });
});

// Create new testimonial
app.post('/api/admin/testimonials', upload.single('photo'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { full_name, position, organization, message, rating, status } = req.body;

  if (!req.file) {
    return res.status(400).json({
      success: false,
      message: "Photo is required"
    });
  }

  const photo = req.file.filename;

  const sql = `
    INSERT INTO testimonials (full_name, position, organization, photo, message, rating, status)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `;

  db.query(sql, [full_name, position, organization, photo, message, rating, status || 'published'], (err, result) => {
    if (err) {
      console.error("Testimonial insert error:", err);
      // Delete uploaded file if database error
      // fs.unlink(path.join(__dirname, "uploads", photo), () => {});
      // return res.status(500).json({
      //   success: false,
      //   message: "Database error"
      // });
    }

    res.json({
      success: true,
      message: "Testimonial created successfully",
      id: result.insertId
    });
  });
});

// Update testimonial
app.put('/api/admin/testimonials/:id', upload.single('photo'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { full_name, position, organization, message, rating, status, currentPhoto } = req.body;
  const newPhoto = req.file ? req.file.filename : null;

  let sql, params;

  if (newPhoto) {
    sql = `
      UPDATE testimonials 
      SET full_name = ?, position = ?, organization = ?, photo = ?, message = ?, rating = ?, status = ?
      WHERE id = ?
    `;
    params = [full_name, position, organization, newPhoto, message, rating, status, req.params.id];

    // Delete old photo if exists
    if (currentPhoto && currentPhoto !== 'null' && currentPhoto !== 'undefined') {
      // fs.unlink(path.join(__dirname, "uploads", currentPhoto), (err) => {
      //   if (err) console.error("Error deleting old photo:", err);
      // });
    }
  } else {
    sql = `
      UPDATE testimonials 
      SET full_name = ?, position = ?, organization = ?, message = ?, rating = ?, status = ?
      WHERE id = ?
    `;
    params = [full_name, position, organization, message, rating, status, req.params.id];
  }

  db.query(sql, params, (err, result) => {
    if (err) {
      console.error("Testimonial update error:", err);
      // if (newPhoto) {
      //   fs.unlink(path.join(__dirname, "uploads", newPhoto), () => {});
      // }
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Testimonial updated successfully"
    });
  });
});

// Toggle testimonial status
app.put('/api/admin/testimonials/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    UPDATE testimonials 
    SET status = CASE 
      WHEN status = 'published' THEN 'draft' 
      ELSE 'published' 
    END
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err, result) => {
    if (err) {
      console.error("Testimonial status update error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Status updated successfully"
    });
  });
});

// Delete testimonial
app.delete('/api/admin/testimonials/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  // First get the photo filename to delete it
  const getPhotoSql = "SELECT photo FROM testimonials WHERE id = ?";

  db.query(getPhotoSql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Testimonial fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0 && results[0].photo) {
      // Delete photo file
      // fs.unlink(path.join(__dirname, "uploads", results[0].photo), (err) => {
      //   if (err) console.error("Error deleting photo:", err);
      // });
    }

    // Delete testimonial
    const deleteSql = "DELETE FROM testimonials WHERE id = ?";
    db.query(deleteSql, [req.params.id], (err, result) => {
      if (err) {
        console.error("Testimonial delete error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Testimonial deleted successfully"
      });
    });
  });
});

// ==================== PARTNERS ADMIN ROUTES ====================

// Get all partners for admin (with status filter)
app.get('/api/admin/partners', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { status } = req.query;
  let sql = `
    SELECT 
      id,
      name,
      logo,
      website_url,
      description,
      status,
      DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM partners
  `;

  const params = [];
  if (status && status !== 'all') {
    sql += ` WHERE status = ?`;
    params.push(status);
  }

  sql += ` ORDER BY created_at DESC`;

  db.query(sql, params, (err, results) => {
    if (err) {
      console.error("Admin partners fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// Get single partner by ID
app.get('/api/admin/partners/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      id,
      name,
      logo,
      website_url,
      description,
      status
    FROM partners 
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Partner fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Partner not found"
      });
    }
    res.json(results[0]);
  });
});

// Create new partner
app.post('/api/admin/partners', upload.single('logo'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { name, website_url, description, status } = req.body;

  if (!req.file) {
    return res.status(400).json({
      success: false,
      message: "Logo is required"
    });
  }

  const logo = req.file.filename;

  const sql = `
    INSERT INTO partners (name, logo, website_url, description, status)
    VALUES (?, ?, ?, ?, ?)
  `;

  db.query(sql, [name, logo, website_url, description, status || 'active'], (err, result) => {
    if (err) {
      console.error("Partner insert error:", err);
      // Delete uploaded file if database error
      // fs.unlink(path.join(__dirname, "uploads", logo), () => {});
      // return res.status(500).json({
      //   success: false,
      //   message: "Database error"
      // });
    }

    res.json({
      success: true,
      message: "Partner created successfully",
      id: result.insertId
    });
  });
});

// Update partner
app.put('/api/admin/partners/:id', upload.single('logo'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { name, website_url, description, status, currentLogo } = req.body;
  const newLogo = req.file ? req.file.filename : null;

  let sql, params;

  if (newLogo) {
    sql = `
      UPDATE partners 
      SET name = ?, logo = ?, website_url = ?, description = ?, status = ?
      WHERE id = ?
    `;
    params = [name, newLogo, website_url, description, status, req.params.id];

    // Delete old logo if exists
    if (currentLogo && currentLogo !== 'null' && currentLogo !== 'undefined') {
      // fs.unlink(path.join(__dirname, "uploads", currentLogo), (err) => {
      //   if (err) console.error("Error deleting old logo:", err);
      // });
    }
  } else {
    sql = `
      UPDATE partners 
      SET name = ?, website_url = ?, description = ?, status = ?
      WHERE id = ?
    `;
    params = [name, website_url, description, status, req.params.id];
  }

  db.query(sql, params, (err, result) => {
    if (err) {
      console.error("Partner update error:", err);
      // if (newLogo) {
      //   fs.unlink(path.join(__dirname, "uploads", newLogo), () => {});
      // }
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Partner updated successfully"
    });
  });
});

// Toggle partner status
app.put('/api/admin/partners/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    UPDATE partners 
    SET status = CASE 
      WHEN status = 'active' THEN 'inactive' 
      ELSE 'active' 
    END
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err, result) => {
    if (err) {
      console.error("Partner status update error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Status updated successfully"
    });
  });
});

// Delete partner
app.delete('/api/admin/partners/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  // First get the logo filename to delete it
  const getLogoSql = "SELECT logo FROM partners WHERE id = ?";

  db.query(getLogoSql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Partner fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0 && results[0].logo) {
      // Delete logo file
      // fs.unlink(path.join(__dirname, "uploads", results[0].logo), (err) => {
      //   if (err) console.error("Error deleting logo:", err);
      // });
    }

    // Delete partner
    const deleteSql = "DELETE FROM partners WHERE id = ?";
    db.query(deleteSql, [req.params.id], (err, result) => {
      if (err) {
        console.error("Partner delete error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Partner deleted successfully"
      });
    });
  });
});

// ==================== PUBLIC ROUTES ====================

// Get all testimonials (public - no auth required)
app.get('/api/testimonials', (req, res) => {
  const sql = `
    SELECT 
      id,
      full_name,
      position,
      organization,
      photo,
      message,
      rating,
      DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM testimonials
    WHERE status = 'published'
    ORDER BY created_at DESC
    LIMIT 50
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Testimonials fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      data: results
    });
  });
});


// 1. GET all gallery images (Public - for website visitors)
app.get('/api/gallery', (req, res) => {
  const sql = `
    SELECT id, title, description, category, image, 
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at
    FROM gallery 
    WHERE status = 'active'
    ORDER BY created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Public gallery fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// 2. GET single gallery image (Public - for lightbox/details)
app.get('/api/gallery/:id', (req, res) => {
  const sql = `
    SELECT id, title, description, category, image, 
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at
    FROM gallery 
    WHERE id = ? AND status = 'active'
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Single gallery fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Image not found"
      });
    }

    res.json(results[0]);
  });
});

// 3. GET all gallery images (Admin - with all data)
app.get('/api/admin/gallery', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT id, title, description, category, image, status, 
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at
    FROM gallery 
    ORDER BY created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Admin gallery fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// 4. GET single gallery image (Admin - for editing)
app.get('/api/admin/gallery/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT id, title, description, category, image, status,
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at
    FROM gallery 
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Admin single gallery fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Image not found"
      });
    }

    res.json(results[0]);
  });
});

// 5. POST new gallery image (Admin)
app.post('/api/admin/gallery', upload.single('image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { title, description, category } = req.body;

  if (!req.file) {
    return res.status(400).json({
      success: false,
      message: "No image file uploaded"
    });
  }

  const image = req.file.filename;

  const sql = `
    INSERT INTO gallery (title, description, category, image, status)
    VALUES (?, ?, ?, ?, 'active')
  `;

  db.query(sql, [title, description, category, image], (err, result) => {
    if (err) {
      console.error("Gallery insert error:", err);
      // Delete uploaded file if database error
      // fs.unlink(path.join(__dirname, "uploads", image), () => { });
      // return res.status(500).json({
      //   success: false,
      //   message: "Database error"
      // });
    }

    res.json({
      success: true,
      message: "Image uploaded successfully",
      id: result.insertId
    });
  });
});

// 6. PUT update gallery image (Admin)
app.put('/api/admin/gallery/:id', upload.single('image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { id } = req.params;
  const { title, description, category, currentImage } = req.body;

  let updateFields = [];
  let values = [];

  // Build dynamic update query
  let sql = "UPDATE gallery SET ";

  if (title !== undefined) {
    updateFields.push("title = ?");
    values.push(title);
  }

  if (description !== undefined) {
    updateFields.push("description = ?");
    values.push(description);
  }

  if (category !== undefined) {
    updateFields.push("category = ?");
    values.push(category);
  }

  // Handle image update if new image was uploaded
  if (req.file) {
    const newImage = req.file.filename;
    updateFields.push("image = ?");
    values.push(newImage);

    // Delete old image file
    // if (currentImage) {
    //   fs.unlink(path.join(__dirname, "uploads", currentImage), (err) => {
    //     if (err) console.error("Old image delete error:", err);
    //   });
    // }
  }

  if (updateFields.length === 0) {
    return res.status(400).json({
      success: false,
      message: "No fields to update"
    });
  }

  sql += updateFields.join(", ") + " WHERE id = ?";
  values.push(id);

  db.query(sql, values, (err) => {
    if (err) {
      console.error("Gallery update error:", err);
      // Delete newly uploaded file if database error
      // if (req.file) {
      //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
      // }
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Image updated successfully"
    });
  });
});

// 7. PUT toggle status (Admin)
app.put('/api/admin/gallery/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    UPDATE gallery
    SET status = CASE 
      WHEN status = 'active' THEN 'inactive'
      ELSE 'active'
    END
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err) => {
    if (err) {
      console.error("Status toggle error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json({ success: true });
  });
});

// 8. DELETE gallery image (Admin)
app.delete('/api/admin/gallery/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { id } = req.params;

  // First get the image filename
  db.query("SELECT image FROM gallery WHERE id = ?", [id], (err, results) => {
    if (err) {
      console.error("Gallery delete error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Image not found"
      });
    }

    const imageFile = results[0].image;

    // Delete from database
    db.query("DELETE FROM gallery WHERE id = ?", [id], (err) => {
      if (err) {
        console.error("Gallery delete error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Delete the image file
      // if (imageFile) {
      //   fs.unlink(path.join(__dirname, "uploads", imageFile), (err) => {
      //     if (err) console.error("Image file delete error:", err);
      //   });
      // }

      res.json({
        success: true,
        message: "Image deleted successfully"
      });
    });
  });
});

// 1. GET all users (Admin)
app.get('/api/admin/users', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT id, full_name, email, role, status, 
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(last_login, '%Y-%m-%d %H:%i:%s') as last_login
    FROM users 
    ORDER BY created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Users fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    // Don't send password hashes
    results.forEach(user => delete user.password);
    res.json(results);
  });
});

// 2. GET single user (Admin)
app.get('/api/admin/users/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT id, full_name, email, role, status, 
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(last_login, '%Y-%m-%d %H:%i:%s') as last_login
    FROM users 
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Single user fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    // Don't send password hash
    delete results[0].password;
    res.json(results[0]);
  });
});

// 3. POST create new user (Admin)
app.post('/api/admin/users', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { full_name, email, password, role, status } = req.body;

  // Validation
  if (!full_name || !email || !password || !role) {
    return res.status(400).json({
      success: false,
      message: "All required fields must be filled"
    });
  }

  // Check if email already exists
  db.query("SELECT id FROM users WHERE email = ?", [email], (err, results) => {
    if (err) {
      console.error("Email check error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0) {
      return res.status(400).json({
        success: false,
        message: "Email already exists"
      });
    }

    // Hash password
    bcrypt.hash(password, 10, (err, hashedPassword) => {
      if (err) {
        console.error("Password hash error:", err);
        return res.status(500).json({
          success: false,
          message: "Password encryption error"
        });
      }

      const sql = `
        INSERT INTO users (full_name, email, password, role, status)
        VALUES (?, ?, ?, ?, ?)
      `;

      db.query(sql, [full_name, email, hashedPassword, role, status || 'active'], (err, result) => {
        if (err) {
          console.error("User insert error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        res.json({
          success: true,
          message: "User created successfully",
          id: result.insertId
        });
      });
    });
  });
});

// 4. PUT update user (Admin)
app.put('/api/admin/users/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { id } = req.params;
  const { full_name, email, password, role, status } = req.body;

  // Check if user exists
  db.query("SELECT * FROM users WHERE id = ?", [id], (err, results) => {
    if (err) {
      console.error("User check error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    const currentUser = results[0];

    // Check if new email already exists (if changed)
    if (email && email !== currentUser.email) {
      db.query("SELECT id FROM users WHERE email = ? AND id != ?", [email, id], (err, emailResults) => {
        if (err) {
          console.error("Email check error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        if (emailResults.length > 0) {
          return res.status(400).json({
            success: false,
            message: "Email already exists"
          });
        }

        updateUser();
      });
    } else {
      updateUser();
    }

    function updateUser() {
      let updateFields = [];
      let values = [];

      // Build dynamic update query
      if (full_name !== undefined) {
        updateFields.push("full_name = ?");
        values.push(full_name);
      }

      if (email !== undefined) {
        updateFields.push("email = ?");
        values.push(email);
      }

      if (role !== undefined) {
        updateFields.push("role = ?");
        values.push(role);
      }

      if (status !== undefined) {
        updateFields.push("status = ?");
        values.push(status);
      }

      // Handle password update if provided
      if (password) {
        bcrypt.hash(password, 10, (err, hashedPassword) => {
          if (err) {
            console.error("Password hash error:", err);
            return res.status(500).json({
              success: false,
              message: "Password encryption error"
            });
          }

          updateFields.push("password = ?");
          values.push(hashedPassword);
          completeUpdate();
        });
      } else {
        completeUpdate();
      }

      function completeUpdate() {
        if (updateFields.length === 0) {
          return res.status(400).json({
            success: false,
            message: "No fields to update"
          });
        }

        let sql = "UPDATE users SET ";
        sql += updateFields.join(", ") + " WHERE id = ?";
        values.push(id);

        db.query(sql, values, (err) => {
          if (err) {
            console.error("User update error:", err);
            return res.status(500).json({
              success: false,
              message: "Database error"
            });
          }

          res.json({
            success: true,
            message: "User updated successfully"
          });
        });
      }
    }
  });
});

// 5. PUT toggle user status (Admin) with Email Notification
app.put('/api/admin/users/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  // First get the current user details before updating
  const getUserSql = "SELECT id, full_name, email, status, role FROM users WHERE id = ?";

  db.query(getUserSql, [req.params.id], (err, userResults) => {
    if (err) {
      console.error("Error fetching user:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (userResults.length === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    const user = userResults[0];
    const oldStatus = user.status;
    const newStatus = oldStatus === 'active' ? 'inactive' : 'active';

    // Update user status
    const updateSql = `
      UPDATE users
      SET status = ?
      WHERE id = ?
    `;

    db.query(updateSql, [newStatus, req.params.id], async (updateErr) => {
      if (updateErr) {
        console.error("Status toggle error:", updateErr);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Send email notification to the user about status change
      try {
        const mailOptions = {
          from: `"HAIP Administration" <${process.env.EMAIL_USER}>`,
          to: user.email,
          subject: `Account Status Update - HAIP Portal`,
          html: `
            <!DOCTYPE html>
            <html>
            <head>
              <meta charset="UTF-8">
              <meta name="viewport" content="width=device-width, initial-scale=1.0">
              <style>
                body {
                  font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                  line-height: 1.6;
                  color: #333;
                  margin: 0;
                  padding: 0;
                }
                .container {
                  max-width: 600px;
                  margin: 0 auto;
                  background: #ffffff;
                }
                .header {
                  background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                  color: white;
                  padding: 30px 20px;
                  text-align: center;
                }
                .header h1 {
                  margin: 0;
                  font-size: 28px;
                  font-weight: 600;
                }
                .content {
                  padding: 30px 20px;
                  background: #f9f9f9;
                }
                .status-box {
                  background: white;
                  padding: 25px;
                  border-radius: 10px;
                  box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                  border-left: 4px solid ${newStatus === 'active' ? '#28a745' : '#dc3545'};
                }
                .greeting {
                  font-size: 20px;
                  color: #4a0a6e;
                  margin-bottom: 20px;
                  font-weight: 600;
                }
                .status-badge {
                  display: inline-block;
                  padding: 8px 16px;
                  border-radius: 20px;
                  font-weight: 600;
                  text-transform: uppercase;
                  font-size: 14px;
                  margin: 15px 0;
                  background: ${newStatus === 'active' ? '#d4edda' : '#f8d7da'};
                  color: ${newStatus === 'active' ? '#155724' : '#721c24'};
                  border: 1px solid ${newStatus === 'active' ? '#c3e6cb' : '#f5c6cb'};
                }
                .user-details {
                  background: #f8f9fa;
                  padding: 20px;
                  border-radius: 8px;
                  margin: 20px 0;
                }
                .user-details p {
                  margin: 10px 0;
                }
                .button {
                  display: inline-block;
                  padding: 12px 30px;
                  background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                  color: white;
                  text-decoration: none;
                  border-radius: 25px;
                  font-weight: 600;
                  margin: 20px 0;
                }
                .footer {
                  background: #333;
                  color: white;
                  padding: 20px;
                  text-align: center;
                  font-size: 14px;
                }
                .footer a {
                  color: #ffd700;
                  text-decoration: none;
                }
                .warning {
                  background: #fff3cd;
                  border: 1px solid #ffeeba;
                  color: #856404;
                  padding: 15px;
                  border-radius: 5px;
                  margin-top: 20px;
                  font-size: 14px;
                }
              </style>
            </head>
            <body>
              <div class="container">
                <div class="header">
                  <h1>🔔 Account Status Update</h1>
                  <p>Your HAIP Portal account has been updated</p>
                </div>
                
                <div class="content">
                  <div class="status-box">
                    <div class="greeting">
                      Dear ${user.full_name},
                    </div>
                    
                    <p>This email is to inform you that your account status on the HAIP Student Portal has been changed.</p>
                    
                    <div style="text-align: center;">
                      <span class="status-badge">
                        ${newStatus === 'active' ? '✓ ACCOUNT ACTIVATED' : '✗ ACCOUNT DEACTIVATED'}
                      </span>
                    </div>
                    
                    <div class="user-details">
                      <h3 style="margin-top: 0; color: #4a0a6e;">Account Details:</h3>
                      <p><strong>Name:</strong> ${user.full_name}</p>
                      <p><strong>Email:</strong> ${user.email}</p>
                      <p><strong>Role:</strong> ${user.role.charAt(0).toUpperCase() + user.role.slice(1)}</p>
                      <p><strong>Previous Status:</strong> <span style="text-transform: capitalize;">${oldStatus}</span></p>
                      <p><strong>New Status:</strong> <span style="text-transform: capitalize; font-weight: 600; color: ${newStatus === 'active' ? '#28a745' : '#dc3545'};">${newStatus}</span></p>
                      <p><strong>Update Date:</strong> ${new Date().toLocaleString()}</p>
                    </div>

                    ${newStatus === 'active' ? `
                      <div style="background: #d4edda; padding: 15px; border-radius: 5px; color: #155724;">
                        <h4 style="margin-top: 0;">🎉 Your account has been activated!</h4>
                        <p>You can now:</p>
                        <ul>
                          <li>Log in to your account</li>
                          <li>Access all portal features</li>
                          <li>View your dashboard</li>
                          <li>Access course materials</li>
                        </ul>
                      </div>
                    ` : `
                      <div style="background: #f8d7da; padding: 15px; border-radius: 5px; color: #721c24;">
                        <h4 style="margin-top: 0;">⚠️ Your account has been deactivated</h4>
                        <p>You will not be able to:</p>
                        <ul>
                          <li>Log in to your account</li>
                          <li>Access portal features</li>
                          <li>View course materials</li>
                        </ul>
                        <p>If you believe this is a mistake, please contact the administration.</p>
                      </div>
                    `}

                    <div style="text-align: center;">
                      <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/login" class="button">
                        Go to Login Page
                      </a>
                    </div>

                    ${newStatus === 'inactive' ? `
                      <div class="warning">
                        <strong>Note:</strong> If you're having trouble accessing your account or need assistance, please contact our support team.
                      </div>
                    ` : ''}
                  </div>
                </div>
                
                <div class="footer">
                  <p>© ${new Date().getFullYear()} HAIP Portal. All rights reserved.</p>
                  <p>This is an automated message from the HAIP Administration.</p>
                  <p>
                    <a href="#">Contact Support</a> | 
                    <a href="#">Privacy Policy</a> | 
                    <a href="#">Terms of Service</a>
                  </p>
                </div>
              </div>
            </body>
            </html>
          `,
          // Plain text version
          text: `
Account Status Update - HAIP Portal

Dear ${user.fullName || user.full_name},

This email is to inform you that your account status on the HAIP Student Portal has been changed.

Status: ${newStatus.toUpperCase()}

Account Details:
- Name: ${user.full_name}
- Email: ${user.email}
- Role: ${user.role}
- Previous Status: ${oldStatus}
- New Status: ${newStatus}
- Update Date: ${new Date().toLocaleString()}

${newStatus === 'active'
              ? 'Your account has been activated! You can now log in and access all portal features.'
              : 'Your account has been deactivated. You will not be able to log in until an administrator reactivates your account.'
            }

Login URL: ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/login

If you have any questions or believe this change was made in error, please contact the administration.

Best regards,
HAIP Administration
          `
        };

        // Send the email
        await transporter.sendMail(mailOptions);
        // console.log(`Status change email sent to ${user.email}`);

      } catch (emailErr) {
        console.error("Error sending status change email:", emailErr);
        // Don't fail the status update if email fails
      }

      // Return success response
      res.json({
        success: true,
        message: `User status updated to ${newStatus}`,
        oldStatus: oldStatus,
        newStatus: newStatus,
        emailSent: true
      });
    });
  });
});

// 6. DELETE user (Admin)
app.delete('/api/admin/users/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { id } = req.params;

  // Check if user exists
  db.query("SELECT id FROM users WHERE id = ?", [id], (err, results) => {
    if (err) {
      console.error("User check error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    // Prevent deleting own account
    if (parseInt(id) === req.session.user.id) {
      return res.status(400).json({
        success: false,
        message: "Cannot delete your own account"
      });
    }

    // Delete user
    db.query("DELETE FROM users WHERE id = ?", [id], (err) => {
      if (err) {
        console.error("User delete error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "User deleted successfully"
      });
    });
  });
});

// 7. POST reset user password (Admin)
app.post('/api/admin/users/:id/reset-password', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { id } = req.params;

  // Generate random password
  const newPassword = Math.random().toString(36).slice(-8) + Math.random().toString(36).slice(-8);

  // Hash the new password
  bcrypt.hash(newPassword, 10, (err, hashedPassword) => {
    if (err) {
      console.error("Password hash error:", err);
      return res.status(500).json({
        success: false,
        message: "Password encryption error"
      });
    }

    // Update user password
    const sql = "UPDATE users SET password = ? WHERE id = ?";

    db.query(sql, [hashedPassword, id], (err, result) => {
      if (err) {
        console.error("Password reset error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Get user email to send notification
      db.query("SELECT email, full_name FROM users WHERE id = ?", [id], (err, results) => {
        if (err || results.length === 0) {
          console.error("User fetch error:", err);
          return res.status(500).json({
            success: false,
            message: "Could not retrieve user information"
          });
        }

        const user = results[0];

        // Here you would typically send an email with the new password
        // For now, we'll just return success
        // In production, implement email sending logic

        res.json({
          success: true,
          message: "Password reset successfully",
          // Note: In production, don't send password in response
          // This is just for demo purposes
          newPassword: newPassword
        });
      });
    });
  });
});

// 8. GET user statistics (Admin)
app.get('/api/admin/users/stats', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      COUNT(*) as total,
      SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) as active,
      SUM(CASE WHEN status = 'inactive' THEN 1 ELSE 0 END) as inactive,
      SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END) as admin_count,
      SUM(CASE WHEN role = 'faculty' THEN 1 ELSE 0 END) as faculty_count,
      SUM(CASE WHEN role = 'student' THEN 1 ELSE 0 END) as student_count,
      DATE_FORMAT(MIN(created_at), '%Y-%m-%d') as first_user_date,
      DATE_FORMAT(MAX(created_at), '%Y-%m-%d') as latest_user_date
    FROM users
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Stats fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json(results[0]);
  });
});

// ----------- ADMIN NEWS API -----------

// Get all news for admin
app.get('/api/admin/news', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT id, title, slug, summary, content, image, author, status,
           DATE_FORMAT(published_at, '%Y-%m-%d %H:%i:%s') as published_at,
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM news 
    ORDER BY created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Admin news fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json({ success: true, data: results });
  });
});

// Get single news article for admin
app.get('/api/admin/news/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT id, title, slug, summary, content, image, author, status,
           DATE_FORMAT(published_at, '%Y-%m-%dT%H:%i') as published_at,
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at
    FROM news 
    WHERE id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Admin single news fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Article not found"
      });
    }

    res.json({ success: true, data: results[0] });
  });
});

// Create new news article
app.post('/api/admin/news', upload.single('image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { title, slug, summary, content, author, status, published_at } = req.body;

  // Validate required fields
  if (!title || !slug) {
    // if (req.file) {
    //   // Delete uploaded file if validation fails
    //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
    // }
    return res.status(400).json({
      success: false,
      message: "Title and slug are required"
    });
  }

  // Clean slug (remove special characters, ensure lowercase)
  const cleanSlug = slug
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, '')
    .replace(/\s+/g, '-')
    .replace(/--+/g, '-')
    .trim();

  // Check if slug already exists
  const checkSlugSql = "SELECT id FROM news WHERE slug = ?";
  db.query(checkSlugSql, [cleanSlug], (err, results) => {
    if (err) {
      console.error("Slug check error:", err);
      // if (req.file) {
      //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
      // }
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0) {
      // if (req.file) {
      //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
      // }
      return res.status(400).json({
        success: false,
        message: "Slug already exists. Please use a different one."
      });
    }

    const image = req.file ? req.file.filename : null;
    const publishedDate = published_at || new Date().toISOString().slice(0, 19).replace('T', ' ');
    const authorName = author || req.session.user.full_name || 'Administrator';

    const sql = `
      INSERT INTO news (title, slug, summary, content, image, author, status, published_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `;

    db.query(sql, [title, cleanSlug, summary, content, image, authorName, status || 'draft', publishedDate], (err, result) => {
      if (err) {
        console.error("News insert error:", err);
        // Delete uploaded file if database error
        // if (req.file) {
        //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
        // }
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "News article created successfully",
        data: { id: result.insertId }
      });
    });
  });
});

// Update news article
app.put('/api/admin/news/:id', upload.single('image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { title, slug, summary, content, author, status, published_at, currentImage } = req.body;

  if (!title || !slug) {
    // if (req.file) {
    //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
    // }
    return res.status(400).json({
      success: false,
      message: "Title and slug are required"
    });
  }

  // Clean slug
  const cleanSlug = slug
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, '')
    .replace(/\s+/g, '-')
    .replace(/--+/g, '-')
    .trim();

  // Check if slug already exists (excluding current article)
  const checkSlugSql = "SELECT id FROM news WHERE slug = ? AND id != ?";
  db.query(checkSlugSql, [cleanSlug, req.params.id], (err, results) => {
    if (err) {
      console.error("Slug check error:", err);
      // if (req.file) {
      //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
      // }
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0) {
      // if (req.file) {
      //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
      // }
      return res.status(400).json({
        success: false,
        message: "Slug already exists. Please use a different one."
      });
    }

    // Handle image update
    let image = currentImage;
    let deleteOldImage = false;

    if (req.file) {
      image = req.file.filename;
      deleteOldImage = true;
    }

    const publishedDate = published_at || new Date().toISOString().slice(0, 19).replace('T', ' ');
    const authorName = author || req.session.user.full_name || 'Administrator';

    const sql = `
      UPDATE news 
      SET title = ?, slug = ?, summary = ?, content = ?, image = ?, 
          author = ?, status = ?, published_at = ?, updated_at = NOW()
      WHERE id = ?
    `;

    db.query(sql, [title, cleanSlug, summary, content, image, authorName, status, publishedDate, req.params.id], (err, result) => {
      if (err) {
        console.error("News update error:", err);
        // if (req.file) {
        //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
        // }
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (result.affectedRows === 0) {
        // if (req.file) {
        //   fs.unlink(path.join(__dirname, "uploads", req.file.filename), () => { });
        // }
        return res.status(404).json({
          success: false,
          message: "Article not found"
        });
      }

      // Delete old image if new one was uploaded
      if (deleteOldImage && currentImage && currentImage !== 'null' && currentImage !== 'undefined') {
        const oldImagePath = path.join(__dirname, "uploads", currentImage);
        // fs.unlink(oldImagePath, (err) => {
        //   if (err && err.code !== 'ENOENT') {
        //     console.error("Error deleting old image:", err);
        //   }
        // });
      }

      res.json({
        success: true,
        message: "News article updated successfully"
      });
    });
  });
});

// Toggle news status (publish/unpublish)
app.put('/api/admin/news/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  // Get current status
  const getStatusSql = "SELECT status FROM news WHERE id = ?";
  db.query(getStatusSql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Status check error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Article not found"
      });
    }

    const currentStatus = results[0].status;
    const newStatus = currentStatus === 'published' ? 'draft' : 'published';
    const publishedDate = newStatus === 'published' ? new Date().toISOString().slice(0, 19).replace('T', ' ') : null;

    const updateSql = newStatus === 'published'
      ? "UPDATE news SET status = ?, published_at = ?, updated_at = NOW() WHERE id = ?"
      : "UPDATE news SET status = ?, updated_at = NOW() WHERE id = ?";

    const params = newStatus === 'published'
      ? [newStatus, publishedDate, req.params.id]
      : [newStatus, req.params.id];

    db.query(updateSql, params, (err, result) => {
      if (err) {
        console.error("Status update error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: `Article ${newStatus === 'published' ? 'published' : 'unpublished'} successfully`,
        data: { newStatus }
      });
    });
  });
});

// Delete news article
app.delete('/api/admin/news/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  // Get image filename before deleting
  const getImageSql = "SELECT image FROM news WHERE id = ?";
  db.query(getImageSql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Image fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Article not found"
      });
    }

    const imageFile = results[0].image;

    // Delete from database
    const deleteSql = "DELETE FROM news WHERE id = ?";
    db.query(deleteSql, [req.params.id], (err, result) => {
      if (err) {
        console.error("News delete error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Delete associated image file if exists
      if (imageFile) {
        const imagePath = path.join(__dirname, "uploads", imageFile);
        // fs.unlink(imagePath, (err) => {
        //   if (err && err.code !== 'ENOENT') {
        //     console.error("Error deleting image file:", err);
        //   }
        // });
      }

      res.json({
        success: true,
        message: "Article deleted successfully"
      });
    });
  });
});

// Get news statistics for dashboard
app.get('/api/admin/news/stats', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      COUNT(*) as total,
      SUM(CASE WHEN status = 'published' THEN 1 ELSE 0 END) as published,
      SUM(CASE WHEN status = 'draft' THEN 1 ELSE 0 END) as draft,
      SUM(CASE WHEN status = 'archived' THEN 1 ELSE 0 END) as archived,
      DATE_FORMAT(MIN(created_at), '%Y-%m-%d') as oldest_date,
      DATE_FORMAT(MAX(created_at), '%Y-%m-%d') as newest_date
    FROM news
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("News stats error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      data: results[0]
    });
  });
});

// Get recent news for admin dashboard
app.get('/api/admin/news/recent', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT id, title, slug, status, image, author,
           DATE_FORMAT(published_at, '%Y-%m-%d') as published_at,
           DATE_FORMAT(created_at, '%Y-%m-%d') as created_at
    FROM news 
    ORDER BY created_at DESC
    LIMIT 5
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Recent news error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({ success: true, data: results });
  });
});


// Add these to your backend API routes:

// Get all students with user info (Admin)
app.get('/api/admin/students', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT s.*, u.full_name, u.email, u.role, u.status, u.last_login,
           DATE_FORMAT(s.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(s.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM students s
    LEFT JOIN users u ON s.user_id = u.id
    ORDER BY s.created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Students fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// Send bulk email to students (Admin)
app.post('/api/admin/students/send-bulk-email', async (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { subject, message, recipients, sendTo } = req.body;

  if (!subject || !message || !recipients || recipients.length === 0) {
    return res.status(400).json({
      success: false,
      message: "Subject, message, and recipients are required"
    });
  }

  let sentCount = 0;
  let failedCount = 0;
  const failedEmails = [];

  // Send email to each recipient
  for (const recipient of recipients) {
    try {
      const userEmail = recipient.user?.email;
      
      if (!userEmail) {
        failedCount++;
        failedEmails.push({
          name: recipient.user?.full_name || "Unknown",
          reason: "No email address"
        });
        continue;
      }

      const mailOptions = {
        from: `"HAIP Administration" <${process.env.EMAIL_USER}>`,
        to: userEmail,
        subject: subject,
        html: `
          <!DOCTYPE html>
          <html>
          <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <style>
              body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                line-height: 1.6;
                color: #333;
                margin: 0;
                padding: 0;
              }
              .container {
                max-width: 600px;
                margin: 0 auto;
                background: #ffffff;
              }
              .header {
                background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                color: white;
                padding: 30px 20px;
                text-align: center;
              }
              .header h1 {
                margin: 0;
                font-size: 28px;
                font-weight: 600;
              }
              .content {
                padding: 30px 20px;
                background: #f9f9f9;
              }
              .message-box {
                background: white;
                padding: 25px;
                border-radius: 10px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                border-left: 4px solid #00b4d8;
              }
              .greeting {
                font-size: 20px;
                color: #4a0a6e;
                margin-bottom: 20px;
                font-weight: 600;
              }
              .message-content {
                background: #f8f6fa;
                padding: 20px;
                border-radius: 8px;
                margin: 20px 0;
                white-space: pre-wrap;
              }
              .student-details {
                background: #f0f7ff;
                padding: 15px;
                border-radius: 8px;
                margin: 20px 0;
                font-size: 14px;
              }
              .footer {
                background: #333;
                color: white;
                padding: 20px;
                text-align: center;
                font-size: 14px;
              }
              .footer a {
                color: #ffd700;
                text-decoration: none;
              }
              .button {
                display: inline-block;
                padding: 12px 30px;
                background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                color: white;
                text-decoration: none;
                border-radius: 25px;
                font-weight: 600;
                margin: 20px 0;
              }
            </style>
          </head>
          <body>
            <div class="container">
              <div class="header">
                <h1>📧 HAIP Portal Announcement</h1>
                <p>Message from the Administration</p>
              </div>
              
              <div class="content">
                <div class="message-box">
                  <div class="greeting">
                    Dear ${recipient.user?.full_name || "Student"},
                  </div>
                  
                  <div class="student-details">
                    <p><strong>Student Information:</strong></p>
                    <p>📋 Registration Number: ${recipient.registration_number || "N/A"}</p>
                    <p>🎓 Program: ${recipient.program || "N/A"}</p>
                    <p>📚 Level/Year: Level ${recipient.level || "N/A"}, Year ${recipient.year_of_study || "N/A"}</p>
                  </div>
                  
                  <h3 style="color: #4a0a6e; margin-top: 20px;">${subject}</h3>
                  
                  <div class="message-content">
                    ${message.replace(/\n/g, '<br/>')}
                  </div>
                  
                  <div style="text-align: center;">
                    <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/dashboard" class="button">
                      Go to Dashboard
                    </a>
                  </div>
                  
                  <p style="margin-top: 20px; font-size: 14px; color: #666;">
                    If you have any questions about this message, please contact the administration.
                  </p>
                </div>
              </div>
              
              <div class="footer">
                <p>© ${new Date().getFullYear()} HAIP Portal. All rights reserved.</p>
                <p>This is an automated message from the HAIP Administration.</p>
                <p>
                  <a href="#">Contact Support</a> | 
                  <a href="#">Privacy Policy</a> | 
                  <a href="#">Terms of Service</a>
                </p>
              </div>
            </div>
          </body>
          </html>
        `,
        text: `
HAIP Portal Announcement

Dear ${recipient.user?.full_name || "Student"},

Student Information:
- Registration Number: ${recipient.registration_number || "N/A"}
- Program: ${recipient.program || "N/A"}
- Level/Year: Level ${recipient.level || "N/A"}, Year ${recipient.year_of_study || "N/A"}

Subject: ${subject}

${message}

If you have any questions about this message, please contact the administration.

Best regards,
HAIP Administration

---
© ${new Date().getFullYear()} HAIP Portal. All rights reserved.
        `
      };

      await transporter.sendMail(mailOptions);
      sentCount++;
      
      // Add small delay to avoid rate limiting
      await new Promise(resolve => setTimeout(resolve, 100));
      
    } catch (error) {
      console.error(`Error sending email to ${recipient.user?.full_name}:`, error);
      failedCount++;
      failedEmails.push({
        name: recipient.user?.full_name || "Unknown",
        reason: error.message
      });
    }
  }

  res.json({
    success: true,
    message: `Emails sent successfully to ${sentCount} recipients`,
    sentCount,
    failedCount,
    failedEmails: failedCount > 0 ? failedEmails : undefined,
    sendTo
  });
});

// Get single student details (Admin)
app.get('/api/admin/students/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT s.*, u.full_name, u.email, u.role, u.status, u.last_login,
           DATE_FORMAT(s.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(s.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM students s
    LEFT JOIN users u ON s.user_id = u.id
    WHERE s.id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Single student fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Student not found"
      });
    }
    res.json(results[0]);
  });
});
// Faculty Management API Routes

// GET all faculty
app.get('/api/admin/faculty', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT f.*, 
           DATE_FORMAT(f.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(f.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM faculty f
    ORDER BY f.created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Faculty fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// GET single faculty
app.get('/api/admin/faculty/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT f.*, 
           DATE_FORMAT(f.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(f.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM faculty f
    WHERE f.id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Single faculty fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Faculty not found"
      });
    }
    res.json(results[0]);
  });
});

// POST create faculty
app.post('/api/admin/faculty', upload.single('image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { full_name, email, phone, position, department, qualification, bio, status } = req.body;
  const profile_image = req.file ? req.file.filename : null;

  // Validation
  if (!full_name || !email || !position || !department) {
    return res.status(400).json({
      success: false,
      message: "Required fields: full_name, email, position, department"
    });
  }

  const sql = `
    INSERT INTO faculty (full_name, email, phone, position, department, qualification, bio, profile_image, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `;

  db.query(sql, [
    full_name, email, phone, position, department, qualification, bio, profile_image, status
  ], (err, result) => {
    if (err) {
      console.error("Create faculty error:", err);

      // Handle duplicate email
      if (err.code === 'ER_DUP_ENTRY') {
        return res.status(400).json({
          success: false,
          message: "Email already exists"
        });
      }

      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Faculty member created successfully",
      id: result.insertId
    });
  });
});

// PUT update faculty
app.put('/api/admin/faculty/:id', upload.single('image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { full_name, email, phone, position, department, qualification, bio, status } = req.body;
  const profile_image = req.file ? req.file.filename : null;

  // Validation
  if (!full_name || !email || !position || !department) {
    return res.status(400).json({
      success: false,
      message: "Required fields: full_name, email, position, department"
    });
  }

  // First, get current faculty to check if we need to delete old image
  db.query('SELECT profile_image FROM faculty WHERE id = ?', [req.params.id], (err, results) => {
    if (err) {
      console.error("Get faculty image error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    const currentImage = results[0]?.profile_image;

    let sql, params;
    if (profile_image) {
      // If new image uploaded, update with new image
      sql = `
        UPDATE faculty 
        SET full_name = ?, email = ?, phone = ?, position = ?, department = ?, 
            qualification = ?, bio = ?, profile_image = ?, status = ?, updated_at = NOW()
        WHERE id = ?
      `;
      params = [full_name, email, phone, position, department, qualification, bio, profile_image, status, req.params.id];

      // Delete old image if it exists
      // if (currentImage) {
      //   const oldImagePath = path.join(__dirname, '..', 'uploads', currentImage);
      //   if (fs.existsSync(oldImagePath)) {
      //     fs.unlinkSync(oldImagePath);
      //   }
      // }
    } else {
      // If no new image, keep current image
      sql = `
        UPDATE faculty 
        SET full_name = ?, email = ?, phone = ?, position = ?, department = ?, 
            qualification = ?, bio = ?, status = ?, updated_at = NOW()
        WHERE id = ?
      `;
      params = [full_name, email, phone, position, department, qualification, bio, status, req.params.id];
    }

    db.query(sql, params, (err, result) => {
      if (err) {
        console.error("Update faculty error:", err);

        // Handle duplicate email
        if (err.code === 'ER_DUP_ENTRY') {
          return res.status(400).json({
            success: false,
            message: "Email already exists"
          });
        }

        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Faculty member updated successfully"
      });
    });
  });
});

// PUT toggle faculty status
app.put('/api/admin/faculty/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  // First get current status
  const sqlCheck = 'SELECT status FROM faculty WHERE id = ?';

  db.query(sqlCheck, [req.params.id], (err, results) => {
    if (err) {
      console.error("Check faculty status error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Faculty not found"
      });
    }

    const currentStatus = results[0].status;
    const newStatus = currentStatus === 'active' ? 'inactive' : 'active';

    const sqlUpdate = 'UPDATE faculty SET status = ?, updated_at = NOW() WHERE id = ?';

    db.query(sqlUpdate, [newStatus, req.params.id], (err, result) => {
      if (err) {
        console.error("Update faculty status error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: `Faculty member ${newStatus === 'active' ? 'activated' : 'deactivated'} successfully`,
        newStatus: newStatus
      });
    });
  });
});

// DELETE faculty
app.delete('/api/admin/faculty/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  // First get faculty to delete image file
  const sqlCheck = 'SELECT profile_image FROM faculty WHERE id = ?';

  db.query(sqlCheck, [req.params.id], (err, results) => {
    if (err) {
      console.error("Check faculty for delete error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Faculty not found"
      });
    }

    // Delete image file if exists
    const imageFile = results[0].profile_image;
    // if (imageFile) {
    //   const imagePath = path.join(__dirname, '..', 'uploads', imageFile);
    //   if (fs.existsSync(imagePath)) {
    //     fs.unlinkSync(imagePath);
    //   }
    // }

    // Delete faculty record
    const sqlDelete = 'DELETE FROM faculty WHERE id = ?';

    db.query(sqlDelete, [req.params.id], (err, result) => {
      if (err) {
        console.error("Delete faculty error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Faculty member deleted successfully"
      });
    });
  });
});


// Get all lecturers for dropdown
app.get('/api/admin/lecturers', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      u.id,
      u.full_name,
      u.email,
      u.status,
      f.position,
      f.department
    FROM users u
    LEFT JOIN faculty f ON u.faculty_id = f.id
    WHERE u.role = 'lecturer'
    ORDER BY u.full_name
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Lecturers fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// ----------- MODULES BACKEND API -----------

// GET all modules
app.get('/api/admin/modules', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      m.*,
      f.full_name as faculty_name,
      f.department as faculty_department,
      u.full_name as created_by_name,
      COUNT(DISTINCT lm.lecturer_id) as lecturer_count,
      COUNT(DISTINCT sm.student_id) as enrolled_count,
      DATE_FORMAT(m.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(m.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM modules m
    LEFT JOIN faculty f ON m.faculty_id = f.id
    LEFT JOIN users u ON m.created_by = u.id
    LEFT JOIN lecturer_modules lm ON m.id = lm.module_id AND lm.is_active = 1
    LEFT JOIN student_modules sm ON m.id = sm.module_id AND sm.status = 'active'
    GROUP BY m.id
    ORDER BY m.created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Modules fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    // Get file sizes for modules with files
    // results.forEach(module => {
    //   if (module.module_file) {
    //     const filePath = path.join(__dirname, 'uploads', module.module_file);
    //     if (fs.existsSync(filePath)) {
    //       const stats = fs.statSync(filePath);
    //       module.file_size = stats.size;
    //     }
    //   }
    // });

    res.json(results);
  });
});

// GET single module by ID
app.get('/api/admin/modules/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      m.*,
      f.full_name as faculty_name,
      f.department as faculty_department,
      f.email as faculty_email,
      f.position as faculty_position,
      u.full_name as created_by_name,
      DATE_FORMAT(m.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(m.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM modules m
    LEFT JOIN faculty f ON m.faculty_id = f.id
    LEFT JOIN users u ON m.created_by = u.id
    WHERE m.id = ?
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Module fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found"
      });
    }

    const module = results[0];

    // Get file size if exists
    if (module.module_file) {
      const filePath = path.join(__dirname, 'uploads', module.module_file);
      if (fs.existsSync(filePath)) {
        const stats = fs.statSync(filePath);
        module.file_size = stats.size;
      }
    }

    // Get lecturer count
    db.query(
      'SELECT COUNT(*) as count FROM lecturer_modules WHERE module_id = ? AND is_active = 1',
      [req.params.id],
      (err, lecturerResults) => {
        if (!err && lecturerResults.length > 0) {
          module.lecturer_count = lecturerResults[0].count;
        }

        // Get enrolled student count
        db.query(
          'SELECT COUNT(*) as count FROM student_modules WHERE module_id = ? AND status = "active"',
          [req.params.id],
          (err, studentResults) => {
            if (!err && studentResults.length > 0) {
              module.enrolled_count = studentResults[0].count;
            }

            res.json(module);
          }
        );
      }
    );
  });
});

// POST create new module
app.post('/api/admin/modules', upload.single('module_file'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const {
    module_code,
    module_name,
    description,
    credits,
    semester,
    year_level,
    faculty_id,
    status
  } = req.body;

  // Validation
  if (!module_code || !module_name || !credits || !semester || !year_level) {
    // Clean up uploaded file if validation fails
    // if (req.file) {
    //   fs.unlinkSync(req.file.path);
    // }
    return res.status(400).json({
      success: false,
      message: "Required fields: module_code, module_name, credits, semester, year_level"
    });
  }

  // Check if module code already exists
  const checkSql = 'SELECT id FROM modules WHERE module_code = ?';
  db.query(checkSql, [module_code.trim()], (err, results) => {
    if (err) {
      console.error("Module check error:", err);
      // if (req.file) fs.unlinkSync(req.file.path);
      // return res.status(500).json({
      //   success: false,
      //   message: "Database error"
      // });
    }

    if (results.length > 0) {
      // if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({
        success: false,
        message: "Module code already exists"
      });
    }

    // Prepare module data
    const moduleData = {
      module_code: module_code.trim().toUpperCase(),
      module_name: module_name.trim(),
      description: description ? description.trim() : null,
      credits: parseInt(credits) || 0,
      semester: parseInt(semester) || 1,
      year_level: parseInt(year_level) || 100,
      faculty_id: faculty_id && faculty_id !== 'null' && faculty_id !== '' ? parseInt(faculty_id) : null,
      status: status || 'active',
      module_file: req.file ? req.file.filename : null,
      created_by: req.session.user.id,
      created_at: new Date(),
      updated_at: new Date()
    };

    // Insert module
    const insertSql = 'INSERT INTO modules SET ?';

    db.query(insertSql, moduleData, (err, result) => {
      if (err) {
        console.error("Add module error:", err);

        // Clean up uploaded file if database error
        // if (req.file) {
        //   fs.unlinkSync(req.file.path);
        // }

        return res.status(500).json({
          success: false,
          message: "Failed to add module to database"
        });
      }

      // Get the newly created module with full details
      const getModuleSql = `
        SELECT 
          m.*,
          f.full_name as faculty_name,
          u.full_name as created_by_name,
          DATE_FORMAT(m.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
          DATE_FORMAT(m.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
        FROM modules m
        LEFT JOIN faculty f ON m.faculty_id = f.id
        LEFT JOIN users u ON m.created_by = u.id
        WHERE m.id = ?
      `;

      db.query(getModuleSql, [result.insertId], (err, moduleResults) => {
        if (err) {
          console.error("Get new module error:", err);
          return res.json({
            success: true,
            message: "Module added successfully but failed to retrieve details",
            module_id: result.insertId
          });
        }

        const module = moduleResults[0];
        module.lecturer_count = 0;
        module.enrolled_count = 0;

        // Get file size if exists
        // if (module.module_file) {
        //   const filePath = path.join(__dirname, 'uploads', module.module_file);
        //   if (fs.existsSync(filePath)) {
        //     const stats = fs.statSync(filePath);
        //     module.file_size = stats.size;
        //   }
        // }

        res.json({
          success: true,
          message: "Module added successfully",
          module: module
        });
      });
    });
  });
});

// PUT update module
app.put('/api/admin/modules/:id', upload.single('module_file'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const moduleId = req.params.id;
  const {
    module_code,
    module_name,
    description,
    credits,
    semester,
    year_level,
    faculty_id,
    status,
    remove_file
  } = req.body;

  // Validation
  if (!module_code || !module_name || !credits || !semester || !year_level) {
    // Clean up uploaded file if validation fails
    // if (req.file) {
    //   fs.unlinkSync(req.file.path);
    // }
    return res.status(400).json({
      success: false,
      message: "Required fields: module_code, module_name, credits, semester, year_level"
    });
  }

  // Check if module exists
  const checkSql = 'SELECT id, module_file FROM modules WHERE id = ?';
  db.query(checkSql, [moduleId], (err, results) => {
    if (err) {
      console.error("Module check error:", err);
      // if (req.file) fs.unlinkSync(req.file.path);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      // if (req.file) fs.unlinkSync(req.file.path);
      return res.status(404).json({
        success: false,
        message: "Module not found"
      });
    }

    const existingModule = results[0];
    let oldFileName = existingModule.module_file;

    // Check if module code already exists (excluding current module)
    const checkCodeSql = 'SELECT id FROM modules WHERE module_code = ? AND id != ?';
    db.query(checkCodeSql, [module_code.trim(), moduleId], (err, codeResults) => {
      if (err) {
        console.error("Module code check error:", err);
        // if (req.file) fs.unlinkSync(req.file.path);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (codeResults.length > 0) {
        // if (req.file) fs.unlinkSync(req.file.path);
        return res.status(400).json({
          success: false,
          message: "Module code already exists"
        });
      }

      // Prepare update data
      const updateData = {
        module_code: module_code.trim().toUpperCase(),
        module_name: module_name.trim(),
        description: description ? description.trim() : null,
        credits: parseInt(credits) || 0,
        semester: parseInt(semester) || 1,
        year_level: parseInt(year_level) || 100,
        faculty_id: faculty_id && faculty_id !== 'null' && faculty_id !== '' ? parseInt(faculty_id) : null,
        status: status || 'active',
        updated_at: new Date()
      };

      // Handle file update
      if (req.file) {
        // Delete old file if exists
        if (oldFileName) {
          const oldFilePath = path.join(__dirname, 'uploads', oldFileName);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old file:", fileErr);
          //   }
          // }
        }
        updateData.module_file = req.file.filename;
      } else if (remove_file === 'true') {
        // Remove file if requested
        if (oldFileName) {
          const oldFilePath = path.join(__dirname, 'uploads', oldFileName);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old file:", fileErr);
          //   }
          // }
        }
        updateData.module_file = null;
      }

      // Update module
      const updateSql = 'UPDATE modules SET ? WHERE id = ?';

      db.query(updateSql, [updateData, moduleId], (err, result) => {
        if (err) {
          console.error("Update module error:", err);

          // Clean up uploaded file if there's an error
          // if (req.file) {
          //   fs.unlinkSync(req.file.path);
          // }

          return res.status(500).json({
            success: false,
            message: "Failed to update module in database"
          });
        }

        // Get the updated module with full details
        const getModuleSql = `
          SELECT 
            m.*,
            f.full_name as faculty_name,
            u.full_name as created_by_name,
            DATE_FORMAT(m.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
            DATE_FORMAT(m.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
          FROM modules m
          LEFT JOIN faculty f ON m.faculty_id = f.id
          LEFT JOIN users u ON m.created_by = u.id
          WHERE m.id = ?
        `;

        db.query(getModuleSql, [moduleId], (err, moduleResults) => {
          if (err) {
            console.error("Get updated module error:", err);
            return res.json({
              success: true,
              message: "Module updated successfully but failed to retrieve details",
              module_id: moduleId
            });
          }

          const module = moduleResults[0];

          // Get lecturer count
          db.query(
            'SELECT COUNT(*) as count FROM lecturer_modules WHERE module_id = ? AND is_active = 1',
            [moduleId],
            (err, lecturerResults) => {
              if (!err && lecturerResults.length > 0) {
                module.lecturer_count = lecturerResults[0].count;
              }

              // Get enrolled student count
              db.query(
                'SELECT COUNT(*) as count FROM student_modules WHERE module_id = ? AND status = "active"',
                [moduleId],
                (err, studentResults) => {
                  if (!err && studentResults.length > 0) {
                    module.enrolled_count = studentResults[0].count;
                  }

                  // Get file size if exists
                  // if (module.module_file) {
                  //   const filePath = path.join(__dirname, 'uploads', module.module_file);
                  //   if (fs.existsSync(filePath)) {
                  //     const stats = fs.statSync(filePath);
                  //     module.file_size = stats.size;
                  //   }
                  // }

                  res.json({
                    success: true,
                    message: "Module updated successfully",
                    module: module
                  });
                }
              );
            }
          );
        });
      });
    });
  });
});

// PUT toggle module status
app.put('/api/admin/modules/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const moduleId = req.params.id;

  // Get current status
  const getStatusSql = 'SELECT status FROM modules WHERE id = ?';

  db.query(getStatusSql, [moduleId], (err, results) => {
    if (err) {
      console.error("Get module status error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found"
      });
    }

    const currentStatus = results[0].status;
    const newStatus = currentStatus === 'active' ? 'inactive' : 'active';

    // Update status
    const updateSql = 'UPDATE modules SET status = ?, updated_at = NOW() WHERE id = ?';

    db.query(updateSql, [newStatus, moduleId], (err, result) => {
      if (err) {
        console.error("Update module status error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to update module status"
        });
      }

      res.json({
        success: true,
        message: `Module ${newStatus === 'active' ? 'activated' : 'deactivated'} successfully`,
        status: newStatus
      });
    });
  });
});

// DELETE module
app.delete('/api/admin/modules/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const moduleId = req.params.id;

  // Check for constraints before deletion
  const checkSql = `
    SELECT 
      m.module_file,
      m.module_name,
      m.module_code,
      (SELECT COUNT(*) FROM lecturer_modules WHERE module_id = m.id AND is_active = 1) as lecturer_count,
      (SELECT COUNT(*) FROM student_modules WHERE module_id = m.id AND status = 'active') as student_count
    FROM modules m
    WHERE m.id = ?
  `;

  db.query(checkSql, [moduleId], (err, results) => {
    if (err) {
      console.error("Check module for delete error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found"
      });
    }

    const moduleData = results[0];
    const lecturerCount = moduleData.lecturer_count || 0;
    const studentCount = moduleData.student_count || 0;

    // Check for constraints
    if (lecturerCount > 0 || studentCount > 0) {
      return res.status(400).json({
        success: false,
        message: "Cannot delete module with active assignments",
        constraints: {
          lecturers: lecturerCount,
          students: studentCount,
          module_name: moduleData.module_name,
          module_code: moduleData.module_code
        }
      });
    }

    // Delete associated file if exists
    // if (moduleData.module_file) {
    //   const filePath = path.join(__dirname, 'uploads', moduleData.module_file);
    //   if (fs.existsSync(filePath)) {
    //     try {
    //       fs.unlinkSync(filePath);
    //     } catch (fileErr) {
    //       console.error("Error deleting module file:", fileErr);
    //     }
    //   }
    // }

    // Delete module from database
    const deleteSql = 'DELETE FROM modules WHERE id = ?';

    db.query(deleteSql, [moduleId], (err, result) => {
      if (err) {
        console.error("Delete module error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to delete module from database"
        });
      }

      res.json({
        success: true,
        message: "Module deleted successfully"
      });
    });
  });
});

// GET assigned lecturers for a module
app.get('/api/admin/modules/:id/lecturers', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      lm.id,
      lm.lecturer_id,
      lm.is_primary,
      lm.is_active,
      DATE_FORMAT(lm.assigned_at, '%Y-%m-%d %H:%i:%s') as assigned_at,
      u.full_name,
      u.email,
      u.status as user_status,
      f.position,
      f.department,
      f.qualification
    FROM lecturer_modules lm
    JOIN users u ON lm.lecturer_id = u.id
    LEFT JOIN faculty f ON u.faculty_id = f.id
    WHERE lm.module_id = ? AND lm.is_active = 1
    ORDER BY lm.is_primary DESC, u.full_name
  `;

  db.query(sql, [req.params.id], (err, results) => {
    if (err) {
      console.error("Assigned lecturers fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// POST assign lecturer to module
app.post('/api/admin/modules/:id/assign-lecturer', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { lecturer_id, is_primary } = req.body;
  const module_id = req.params.id;
  const admin_id = req.session.user.id;

  // Validation
  if (!lecturer_id) {
    return res.status(400).json({
      success: false,
      message: "Lecturer ID is required"
    });
  }

  // Get module details and lecturer email in parallel
  const getModuleSql = "SELECT id, module_code, module_name, credits, faculty_id, status FROM modules WHERE id = ?";
  const getLecturerSql = "SELECT id, full_name, email, status FROM users WHERE id = ? AND role = 'lecturer'";
  const getAdminSql = "SELECT full_name, email FROM users WHERE id = ?";

  // First check if module exists and is active
  db.query(getModuleSql, [module_id], (err, moduleResults) => {
    if (err) {
      console.error("Module check error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (moduleResults.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found"
      });
    }

    const module = moduleResults[0];

    if (module.status !== 'active') {
      return res.status(400).json({
        success: false,
        message: "Cannot assign lecturer to inactive module"
      });
    }

    // Check if lecturer exists and is active
    db.query(getLecturerSql, [lecturer_id], (err, lecturerResults) => {
      if (err) {
        console.error("Lecturer check error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (lecturerResults.length === 0) {
        return res.status(404).json({
          success: false,
          message: "Lecturer not found"
        });
      }

      const lecturer = lecturerResults[0];

      if (lecturer.status !== 'active') {
        return res.status(400).json({
          success: false,
          message: "Cannot assign module to inactive lecturer"
        });
      }

      // Get admin details for email signature
      db.query(getAdminSql, [admin_id], (err, adminResults) => {
        if (err) {
          console.error("Admin fetch error:", err);
          // Continue without admin details
        }
        const admin = adminResults && adminResults.length > 0 ? adminResults[0] : { full_name: 'Administrator' };

        // Check if lecturer is already assigned to this module (active assignment)
        db.query(
          'SELECT id FROM lecturer_modules WHERE module_id = ? AND lecturer_id = ? AND is_active = 1',
          [module_id, lecturer_id],
          (err, assignmentResults) => {
            if (err) {
              console.error("Assignment check error:", err);
              return res.status(500).json({
                success: false,
                message: "Database error"
              });
            }

            if (assignmentResults.length > 0) {
              return res.status(400).json({
                success: false,
                message: "Lecturer is already assigned to this module"
              });
            }

            // If setting as primary, unset any existing primary lecturer
            if (is_primary) {
              db.query(
                'UPDATE lecturer_modules SET is_primary = 0 WHERE module_id = ? AND is_active = 1',
                [module_id],
                (err) => {
                  if (err) {
                    console.error("Update primary error:", err);
                    // Continue anyway
                  }
                }
              );
            }

            // Check if there's an inactive assignment to reuse
            db.query(
              'SELECT id FROM lecturer_modules WHERE module_id = ? AND lecturer_id = ? AND is_active = 0',
              [module_id, lecturer_id],
              (err, inactiveResults) => {
                if (err) {
                  console.error("Inactive assignment check error:", err);
                  return res.status(500).json({
                    success: false,
                    message: "Database error"
                  });
                }

                const processAssignment = (assignmentId, reactivated) => {
                  // Send email notification to lecturer
                  sendAssignmentEmail(lecturer, module, admin, is_primary, reactivated);

                  res.json({
                    success: true,
                    message: "Module assigned to lecturer successfully",
                    assignment_id: assignmentId,
                    reactivated: reactivated,
                    emailSent: true
                  });
                };

                if (inactiveResults.length > 0) {
                  // Reactivate existing assignment
                  const updateSql = `
                    UPDATE lecturer_modules 
                    SET is_primary = ?, is_active = 1, assigned_at = NOW()
                    WHERE id = ?
                  `;

                  db.query(updateSql, [is_primary ? 1 : 0, inactiveResults[0].id], (err, result) => {
                    if (err) {
                      console.error("Reactivate assignment error:", err);
                      return res.status(500).json({
                        success: false,
                        message: "Failed to assign module to lecturer"
                      });
                    }

                    processAssignment(inactiveResults[0].id, true);
                  });
                } else {
                  // Create new assignment
                  const assignSql = `
                    INSERT INTO lecturer_modules (lecturer_id, module_id, is_primary, is_active, assigned_at)
                    VALUES (?, ?, ?, 1, NOW())
                  `;

                  db.query(assignSql, [lecturer_id, module_id, is_primary ? 1 : 0], (err, result) => {
                    if (err) {
                      console.error("Assign module error:", err);
                      return res.status(500).json({
                        success: false,
                        message: "Failed to assign module to lecturer"
                      });
                    }

                    processAssignment(result.insertId, false);
                  });
                }
              }
            );
          }
        );
      });
    });
  });
});

// Helper function to send assignment email
function sendAssignmentEmail(lecturer, module, admin, isPrimary, reactivated) {
  const assignmentType = reactivated ? 'reassigned' : 'assigned';
  const primaryStatus = isPrimary ? 'Primary Lecturer' : 'Supporting Lecturer';

  const mailOptions = {
    from: `"HAIP Academic Affairs" <${process.env.EMAIL_USER}>`,
    to: lecturer.email,
    subject: `📚 Module Assignment: ${module.module_code} - ${module.module_name}`,
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
          body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            margin: 0;
            padding: 0;
          }
          .container {
            max-width: 600px;
            margin: 0 auto;
            background: #ffffff;
          }
          .header {
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            padding: 30px 20px;
            text-align: center;
          }
          .header h1 {
            margin: 0;
            font-size: 28px;
            font-weight: 600;
          }
          .header p {
            margin: 10px 0 0;
            opacity: 0.9;
          }
          .content {
            padding: 30px 20px;
            background: #f9f9f9;
          }
          .assignment-box {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-left: 4px solid ${isPrimary ? '#4a0a6e' : '#f39c12'};
          }
          .greeting {
            font-size: 20px;
            color: #4a0a6e;
            margin-bottom: 20px;
            font-weight: 600;
          }
          .badge {
            display: inline-block;
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: 600;
            font-size: 14px;
            margin: 15px 0;
            background: ${isPrimary ? '#e6d4ff' : '#fff3cd'};
            color: ${isPrimary ? '#4a0a6e' : '#856404'};
            border: 1px solid ${isPrimary ? '#4a0a6e' : '#ffeeba'};
          }
          .module-details {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
          }
          .module-details h3 {
            color: #4a0a6e;
            margin-top: 0;
            margin-bottom: 15px;
            font-size: 18px;
          }
          .detail-row {
            display: flex;
            margin-bottom: 10px;
            padding: 8px;
            background: white;
            border-radius: 5px;
          }
          .detail-label {
            font-weight: 600;
            width: 140px;
            color: #555;
          }
          .detail-value {
            flex: 1;
            color: #333;
          }
          .primary-info {
            background: ${isPrimary ? '#e6d4ff' : '#f8f9fa'};
            padding: 15px;
            border-radius: 5px;
            margin-top: 20px;
            border-left: 3px solid ${isPrimary ? '#4a0a6e' : '#f39c12'};
          }
          .button {
            display: inline-block;
            padding: 12px 30px;
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            text-decoration: none;
            border-radius: 25px;
            font-weight: 600;
            margin: 20px 0;
          }
          .footer {
            background: #333;
            color: white;
            padding: 20px;
            text-align: center;
            font-size: 14px;
          }
          .footer a {
            color: #ffd700;
            text-decoration: none;
          }
          .timestamp {
            color: #999;
            font-size: 13px;
            margin-top: 10px;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>📚 Module Assignment Notification</h2>
            <p>HAIP Academic Portal</p>
          </div>
          
          <div class="content">
            <div class="assignment-box">
              <div class="greeting">
                Dear Dr. ${lecturer.full_name},
              </div>
              
              <p>This email is to inform you that you have been <strong>${assignmentType}</strong> to the following module:</p>
              
              <div style="text-align: center;">
                <span class="badge">
                  ${primaryStatus}
                </span>
              </div>
              
              <div class="module-details">
                <h3>📋 Module Information</h3>
                
                <div class="detail-row">
                  <span class="detail-label">Module Code:</span>
                  <span class="detail-value"><strong>${module.module_code}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Module Name:</span>
                  <span class="detail-value"><strong>${module.module_name}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Department:</span>
                  <span class="detail-value">${module.faculty_id || 'Not specified'}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Credits:</span>
                  <span class="detail-value">${module.credits || 'N/A'}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Assignment Type:</span>
                  <span class="detail-value">${assignmentType}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Assignment Date:</span>
                  <span class="detail-value">${new Date().toLocaleString()}</span>
                </div>
              </div>
              
              <div class="primary-info">
                <h4 style="margin-top: 0; color: ${isPrimary ? '#4a0a6e' : '#856404'};">${isPrimary ? '🎯 Primary Lecturer Responsibilities' : '🤝 Supporting Lecturer Responsibilities'}</h4>
                ${isPrimary ? `
                  <ul style="margin-bottom: 0;">
                    <li>Lead module delivery and coordination</li>
                    <li>Develop and update course materials</li>
                    <li>Coordinate with supporting lecturers</li>
                    <li>Manage student assessments and grading</li>
                    <li>Primary point of contact for module queries</li>
                  </ul>
                ` : `
                  <ul style="margin-bottom: 0;">
                    <li>Assist in module delivery</li>
                    <li>Support student learning activities</li>
                    <li>Participate in assessment and grading</li>
                    <li>Collaborate with primary lecturer</li>
                    <li>Provide additional academic support</li>
                  </ul>
                `}
              </div>
              
              <div style="text-align: center;">
                <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/lecturer/modules" class="button">
                  View Module Details
                </a>
              </div>
              
              <p style="margin-top: 20px;">
                <strong>Next Steps:</strong><br>
                1. Log in to the lecturer portal to access module materials<br>
                2. Review module curriculum and prepare teaching materials<br>
                3. Coordinate with department head for any additional resources<br>
                4. Access student lists and communication tools
              </p>
              
              <p style="color: #666; font-size: 14px; margin-top: 20px;">
                If you have any questions regarding this assignment, please contact the Academic Affairs office or your department head.
              </p>
              
              <div class="timestamp">
                Assignment processed by: ${admin.full_name} (Administrator)
              </div>
            </div>
          </div>
          
          <div class="footer">
            <p>© ${new Date().getFullYear()} HAIP - Higher Agricultural Institute of Paris</p>
            <p>This is an automated message from the Academic Management System</p>
            <p>
              <a href="#">Academic Calendar</a> | 
              <a href="#">Faculty Resources</a> | 
              <a href="#">Support</a>
            </p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `
MODULE ASSIGNMENT NOTIFICATION - HAIP Academic Portal

Dear Dr. ${lecturer.full_name},

This email is to inform you that you have been ${assignmentType} as ${primaryStatus} for the following module:

MODULE INFORMATION:
------------------
Module Code: ${module.module_code}
Module Name: ${module.module_name}
Department: ${module.faculty_id || 'Not specified'}
Credits: ${module.credits || 'N/A'}
Assignment Type: ${assignmentType}
Assignment Date: ${new Date().toLocaleString()}

${isPrimary ? 'PRIMARY LECTURER RESPONSIBILITIES:' : 'SUPPORTING LECTURER RESPONSIBILITIES:'}
${isPrimary ?
        '- Lead module delivery and coordination\n- Develop and update course materials\n- Coordinate with supporting lecturers\n- Manage student assessments and grading\n- Primary point of contact for module queries' :
        '- Assist in module delivery\n- Support student learning activities\n- Participate in assessment and grading\n- Collaborate with primary lecturer\n- Provide additional academic support'
      }

NEXT STEPS:
1. Log in to the lecturer portal to access module materials
2. Review module curriculum and prepare teaching materials
3. Coordinate with department head for any additional resources
4. Access student lists and communication tools

Module Portal Link: ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/lecturer/modules/

If you have any questions regarding this assignment, please contact the Academic Affairs office or your department head.

Assignment processed by: ${admin.full_name} (Administrator)

Best regards,
HAIP Academic Affairs
Higher Agricultural Institute of Paris
    `
  };

  // Send the email
  transporter.sendMail(mailOptions, (error, info) => {
    if (error) {
      console.error("Error sending assignment email to lecturer:", error);
    } else {
      console.log(`Assignment email sent to lecturer ${lecturer.email}: ${info.response}`);

      // Log email in database (optional)
      const logSql = `
        INSERT INTO email_logs (recipient_email, email_type, reference_id, status, sent_at)
        VALUES (?, 'module_assignment', ?, 'sent', NOW())
      `;
      db.query(logSql, [lecturer.email, lecturer.full_name, module.id], (logErr) => {
        if (logErr) {
          console.error("Failed to log email:", logErr);
        }
      });
    }
  });
}

// DELETE unassign lecturer from module
app.delete('/api/admin/modules/:moduleId/lecturers/:lecturerId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { moduleId, lecturerId } = req.params;

  // Soft delete - set is_active to 0 instead of deleting
  const sql = 'UPDATE lecturer_modules SET is_active = 0 WHERE module_id = ? AND lecturer_id = ? AND is_active = 1';

  db.query(sql, [moduleId, lecturerId], (err, result) => {
    if (err) {
      console.error("Unassign lecturer error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: "Active assignment not found"
      });
    }

    res.json({
      success: true,
      message: "Lecturer unassigned from module successfully"
    });
  });
});

// GET faculty list for dropdown
app.get('/api/admin/faculty', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      f.id,
      f.full_name,
      f.email,
      f.department,
      f.position,
      f.status
    FROM faculty f
    WHERE f.status = 'active'
    ORDER BY f.full_name
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Faculty fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// GET lecturers list for assignment dropdown
app.get('/api/admin/lecturers', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      u.id,
      u.full_name,
      u.email,
      u.status as user_status,
      f.position,
      f.department
    FROM users u
    LEFT JOIN faculty f ON u.faculty_id = f.id
    WHERE u.role = 'lecturer' AND u.status = 'active'
    ORDER BY u.full_name
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Lecturers fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// Serve uploaded files
app.get('/api/admin/modules/:id/download', (req, res) => {
  const moduleId = req.params.id;

  db.query('SELECT module_file FROM modules WHERE id = ?', [moduleId], (err, results) => {
    if (err) {
      console.error("Module file fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0 || !results[0].module_file) {
      return res.status(404).json({
        success: false,
        message: "File not found"
      });
    }

    const fileName = results[0].module_file;
    const filePath = path.join(__dirname, 'uploads', fileName);

    if (!fs.existsSync(filePath)) {
      return res.status(404).json({
        success: false,
        message: "File not found on server"
      });
    }

    res.download(filePath, fileName, (err) => {
      if (err) {
        console.error("File download error:", err);
        if (!res.headersSent) {
          res.status(500).json({
            success: false,
            message: "Failed to download file"
          });
        }
      }
    });
  });
});


// ----------- ADMIN PROFILE BACKEND API -----------

// GET admin profile
app.get('/api/admin/profile', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      u.*,
      f.full_name as faculty_name,
      f.department as faculty_department,
      f.position as faculty_position,
      DATE_FORMAT(u.created_at, '%Y-%m-%d %H:%i:%s') as created_at_formatted,
      DATE_FORMAT(u.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at_formatted,
      DATE_FORMAT(u.last_login, '%Y-%m-%d %H:%i:%s') as last_login_formatted
    FROM users u
    LEFT JOIN faculty f ON u.faculty_id = f.id
    WHERE u.id = ?
  `;

  db.query(sql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Admin profile fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Admin profile not found"
      });
    }

    // Remove password from response
    const adminData = { ...results[0] };
    delete adminData.password;

    res.json(adminData);
  });
});

// PUT update admin profile (basic info)
app.put('/api/admin/profile', upload.single('profile_image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const {
    full_name,
    email,
    bio,
    faculty_id
  } = req.body;

  // Validation
  if (!full_name || !email) {
    // if (req.file) fs.unlinkSync(req.file.path);
    return res.status(400).json({
      success: false,
      message: "Full name and email are required"
    });
  }

  // Check if email already exists (excluding current admin)
  const checkEmailSql = 'SELECT id FROM users WHERE email = ? AND id != ?';
  db.query(checkEmailSql, [email, req.session.user.id], (err, results) => {
    if (err) {
      console.error("Email check error:", err);
      // if (req.file) fs.unlinkSync(req.file.path);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0) {
      // if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({
        success: false,
        message: "Email already exists"
      });
    }

    // Get current admin data
    const getCurrentSql = 'SELECT profile_image FROM users WHERE id = ?';
    db.query(getCurrentSql, [req.session.user.id], (err, currentResults) => {
      if (err) {
        console.error("Get current admin error:", err);
        // if (req.file) fs.unlinkSync(req.file.path);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      const currentAdmin = currentResults[0];
      let oldProfileImage = currentAdmin.profile_image;

      // Prepare update data
      const updateData = {
        full_name: full_name.trim(),
        email: email.trim(),
        bio: bio ? bio.trim() : null,
        faculty_id: faculty_id && faculty_id !== 'null' && faculty_id !== '' ? parseInt(faculty_id) : null,
        updated_at: new Date()
      };

      // Handle profile image update
      if (req.file) {
        // Delete old profile image if exists
        if (oldProfileImage) {
          const oldFilePath = path.join(__dirname, 'uploads', oldProfileImage);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old profile image:", fileErr);
          //   }
          // }
        }
        updateData.profile_image = req.file.filename;
      } else if (req.body.remove_profile_image === 'true') {
        // Remove profile image if requested
        if (oldProfileImage) {
          const oldFilePath = path.join(__dirname, 'uploads', oldProfileImage);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old profile image:", fileErr);
          //   }
          // }
        }
        updateData.profile_image = null;
      }

      // Update admin profile
      const updateSql = 'UPDATE users SET ? WHERE id = ?';

      db.query(updateSql, [updateData, req.session.user.id], (err, result) => {
        if (err) {
          console.error("Update admin profile error:", err);

          // Clean up uploaded file if there's an error
          // if (req.file) {
          //   fs.unlinkSync(req.file.path);
          // }

          return res.status(500).json({
            success: false,
            message: "Failed to update profile"
          });
        }

        // Get the updated admin data
        const getAdminSql = `
          SELECT 
            u.*,
            f.full_name as faculty_name,
            f.department as faculty_department,
            f.position as faculty_position,
            DATE_FORMAT(u.created_at, '%Y-%m-%d %H:%i:%s') as created_at_formatted,
            DATE_FORMAT(u.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at_formatted,
            DATE_FORMAT(u.last_login, '%Y-%m-%d %H:%i:%s') as last_login_formatted
          FROM users u
          LEFT JOIN faculty f ON u.faculty_id = f.id
          WHERE u.id = ?
        `;

        db.query(getAdminSql, [req.session.user.id], (err, adminResults) => {
          if (err) {
            console.error("Get updated admin error:", err);
            return res.json({
              success: true,
              message: "Profile updated successfully but failed to retrieve updated data"
            });
          }

          const adminData = { ...adminResults[0] };
          delete adminData.password;

          // Update session data
          req.session.user.full_name = adminData.full_name;
          req.session.user.email = adminData.email;
          req.session.user.profile_image = adminData.profile_image;

          res.json({
            success: true,
            message: "Profile updated successfully",
            admin: adminData
          });
        });
      });
    });
  });
});

// PUT change password
app.put('/api/admin/profile/change-password', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { current_password, new_password, confirm_password } = req.body;

  // Validation
  if (!current_password || !new_password || !confirm_password) {
    return res.status(400).json({
      success: false,
      message: "All password fields are required"
    });
  }

  if (new_password !== confirm_password) {
    return res.status(400).json({
      success: false,
      message: "New passwords do not match"
    });
  }

  if (new_password.length < 6) {
    return res.status(400).json({
      success: false,
      message: "New password must be at least 6 characters long"
    });
  }

  // Get current password
  const getPasswordSql = 'SELECT password FROM users WHERE id = ?';
  db.query(getPasswordSql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Get password error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Admin not found"
      });
    }

    // Verify current password
    const currentHashedPassword = results[0].password;
    // Note: You should use bcrypt.compare() here if you're using bcrypt
    // For this example, I'm assuming simple comparison (adjust based on your auth system)
    if (current_password !== currentHashedPassword) {
      return res.status(400).json({
        success: false,
        message: "Current password is incorrect"
      });
    }

    // Hash new password (use bcrypt in production)
    // const hashedNewPassword = await bcrypt.hash(new_password, 10);
    const hashedNewPassword = new_password; // Simple for demo, use bcrypt in production

    // Update password
    const updateSql = 'UPDATE users SET password = ?, updated_at = NOW() WHERE id = ?';

    db.query(updateSql, [hashedNewPassword, req.session.user.id], (err, result) => {
      if (err) {
        console.error("Change password error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to change password"
        });
      }

      res.json({
        success: true,
        message: "Password changed successfully"
      });
    });
  });
});


// Get all users for messaging (excluding current user)
app.get('/api/messages/users', async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized"
      });
    }

    const currentUserId = req.session.user.id;
    const currentUserRole = req.session.user.role;

    // Get all active users except current user
    const usersQuery = `
      SELECT 
        u.id, 
        u.full_name, 
        u.email, 
        u.role,
        u.created_at,
        CASE 
          WHEN u.role = 'admin' THEN 'Administrator'
          WHEN u.role = 'staff' THEN 'Staff'
          WHEN u.role = 'student' THEN 'Student'
          ELSE u.role
        END as role_display,
        (
          SELECT m.message 
          FROM messages m 
          WHERE (m.sender_id = u.id AND m.receiver_id = ?) 
             OR (m.sender_id = ? AND m.receiver_id = u.id)
          ORDER BY m.created_at DESC 
          LIMIT 1
        ) as last_message,
        (
          SELECT COUNT(*) 
          FROM messages m 
          WHERE m.receiver_id = ? 
            AND m.sender_id = u.id 
            AND m.is_read = FALSE
        ) as unread_count,
        (
          SELECT m.created_at 
          FROM messages m 
          WHERE (m.sender_id = u.id AND m.receiver_id = ?) 
             OR (m.sender_id = ? AND m.receiver_id = u.id)
          ORDER BY m.created_at DESC 
          LIMIT 1
        ) as last_message_time
      FROM users u
      WHERE u.id != ? 
        AND u.status = 'active'
      ORDER BY 
        FIELD(u.role, 'admin', 'staff', 'student'),
        u.full_name
    `;

    db.query(usersQuery, [
      currentUserId, currentUserId,
      currentUserId,
      currentUserId, currentUserId,
      currentUserId
    ], (err, users) => {
      if (err) {
        console.error("Error fetching users:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Get current user info
      const currentUserQuery = `
        SELECT 
          id, 
          full_name, 
          email, 
          role
        FROM users 
        WHERE id = ?
      `;

      db.query(currentUserQuery, [currentUserId], (userErr, userResult) => {
        if (userErr) {
          console.error("Error fetching current user:", userErr);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        // Calculate total unread count
        const totalUnread = users.reduce((sum, user) => sum + (user.unread_count || 0), 0);

        res.json({
          success: true,
          users: users.map(user => ({
            ...user,
            unread_count: user.unread_count || 0,
            last_message: user.last_message || 'No messages yet',
            last_message_time: user.last_message_time || null
          })),
          currentUser: userResult[0] || null,
          totalUnread: totalUnread
        });
      });
    });
  } catch (error) {
    console.error("Server error in /api/messages/users:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});

// Get conversation with a specific user
app.get('/api/messages/conversation/:userId', async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized"
      });
    }

    const currentUserId = req.session.user.id;
    const otherUserId = req.params.userId;

    // Validate user exists
    const userCheckQuery = `
      SELECT id, full_name, email, role
      FROM users 
      WHERE id = ? AND status = 'active'
    `;

    db.query(userCheckQuery, [otherUserId], (checkErr, checkResult) => {
      if (checkErr) {
        console.error("Error checking user:", checkErr);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (checkResult.length === 0) {
        return res.status(404).json({
          success: false,
          message: "User not found"
        });
      }

      // Get conversation messages
      const messagesQuery = `
        SELECT 
          m.*,
          DATE_FORMAT(m.created_at, '%Y-%m-%d %H:%i:%s') as formatted_date,
          DATE_FORMAT(m.created_at, '%h:%i %p') as time_only,
          DATE_FORMAT(m.created_at, '%M %d, %Y') as date_only,
          sender.full_name as sender_name,
          sender.role as sender_role,
          receiver.full_name as receiver_name,
          receiver.role as receiver_role
        FROM messages m
        LEFT JOIN users sender ON m.sender_id = sender.id
        LEFT JOIN users receiver ON m.receiver_id = receiver.id
        WHERE (m.sender_id = ? AND m.receiver_id = ?)
           OR (m.sender_id = ? AND m.receiver_id = ?)
        ORDER BY m.created_at ASC
      `;

      db.query(messagesQuery, [currentUserId, otherUserId, otherUserId, currentUserId], (msgErr, messages) => {
        if (msgErr) {
          console.error("Error fetching messages:", msgErr);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        // Mark all received messages as read
        const markReadQuery = `
          UPDATE messages 
          SET is_read = TRUE 
          WHERE receiver_id = ? 
            AND sender_id = ?
            AND is_read = FALSE
        `;

        db.query(markReadQuery, [currentUserId, otherUserId], (readErr) => {
          if (readErr) {
            console.error("Error marking messages as read:", readErr);
          }

          res.json({
            success: true,
            messages: messages,
            user: checkResult[0],
            currentUserId: currentUserId
          });
        });
      });
    });
  } catch (error) {
    console.error("Server error in /api/messages/conversation:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});

// Send a new message
app.post('/api/messages/send', async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized"
      });
    }

    const { receiverId, message } = req.body;
    const senderId = req.session.user.id;

    // Validate input
    if (!receiverId || !message || !message.trim()) {
      return res.status(400).json({
        success: false,
        message: "Receiver ID and message are required"
      });
    }

    // Check if receiver exists
    const receiverCheckQuery = `
      SELECT id, full_name, email, role
      FROM users 
      WHERE id = ? AND status = 'active'
    `;

    db.query(receiverCheckQuery, [receiverId], (checkErr, checkResult) => {
      if (checkErr) {
        console.error("Error checking receiver:", checkErr);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (checkResult.length === 0) {
        return res.status(404).json({
          success: false,
          message: "Receiver not found"
        });
      }

      // Insert message
      const insertQuery = `
        INSERT INTO messages (
          sender_id, 
          receiver_id, 
          message, 
          message_type,
          is_read,
          created_at
        ) VALUES (?, ?, ?, 'general', FALSE, NOW())
      `;

      db.query(insertQuery, [senderId, receiverId, message.trim()], (insertErr, result) => {
        if (insertErr) {
          console.error("Error sending message:", insertErr);
          return res.status(500).json({
            success: false,
            message: "Failed to send message"
          });
        }

        // Get the inserted message
        const getMessageQuery = `
          SELECT 
            m.*,
            DATE_FORMAT(m.created_at, '%Y-%m-%d %H:%i:%s') as formatted_date,
            DATE_FORMAT(m.created_at, '%h:%i %p') as time_only,
            sender.full_name as sender_name,
            sender.role as sender_role,
            receiver.full_name as receiver_name,
            receiver.role as receiver_role
          FROM messages m
          LEFT JOIN users sender ON m.sender_id = sender.id
          LEFT JOIN users receiver ON m.receiver_id = receiver.id
          WHERE m.id = ?
        `;

        db.query(getMessageQuery, [result.insertId], (getErr, messageResult) => {
          if (getErr) {
            console.error("Error getting sent message:", getErr);
            return res.status(500).json({
              success: false,
              message: "Message sent but failed to retrieve details"
            });
          }

          res.json({
            success: true,
            message: "Message sent successfully",
            messageData: messageResult[0]
          });
        });
      });
    });
  } catch (error) {
    console.error("Server error in /api/messages/send:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});

// Get unread counts
app.get('/api/messages/unread-counts', async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized"
      });
    }

    const userId = req.session.user.id;

    const query = `
      SELECT 
        sender_id,
        COUNT(*) as unread_count
      FROM messages 
      WHERE receiver_id = ? 
        AND is_read = FALSE
      GROUP BY sender_id
    `;

    db.query(query, [userId], (err, result) => {
      if (err) {
        console.error("Error fetching unread counts:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      const unreadCounts = {};
      result.forEach(row => {
        unreadCounts[row.sender_id] = row.unread_count;
      });

      res.json({
        success: true,
        unreadCounts: unreadCounts
      });
    });
  } catch (error) {
    console.error("Server error in /api/messages/unread-counts:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});

// Mark message as read
app.put('/api/messages/:id/read', async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized"
      });
    }

    const messageId = req.params.id;
    const userId = req.session.user.id;

    const query = `
      UPDATE messages 
      SET is_read = TRUE 
      WHERE id = ? 
        AND receiver_id = ?
        AND is_read = FALSE
    `;

    db.query(query, [messageId, userId], (err, result) => {
      if (err) {
        console.error("Error marking message as read:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Message marked as read",
        affectedRows: result.affectedRows
      });
    });
  } catch (error) {
    console.error("Server error in /api/messages/:id/read:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});

// Delete a message
app.delete('/api/messages/:id', async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized"
      });
    }

    const messageId = req.params.id;
    const userId = req.session.user.id;

    const query = "DELETE FROM messages WHERE id = ? AND sender_id = ?";

    db.query(query, [messageId, userId], (err, result) => {
      if (err) {
        console.error("Error deleting message:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (result.affectedRows === 0) {
        return res.status(404).json({
          success: false,
          message: "Message not found or you don't have permission to delete it"
        });
      }

      res.json({
        success: true,
        message: "Message deleted successfully"
      });
    });
  } catch (error) {
    console.error("Server error in /api/messages/:id:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});

// Get total unread count
app.get('/api/messages/total-unread', async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized"
      });
    }

    const userId = req.session.user.id;

    const query = `
      SELECT COUNT(*) as total_unread
      FROM messages 
      WHERE receiver_id = ? 
        AND is_read = FALSE
    `;

    db.query(query, [userId], (err, result) => {
      if (err) {
        console.error("Error fetching total unread:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        totalUnread: result[0].total_unread || 0
      });
    });
  } catch (error) {
    console.error("Server error in /api/messages/total-unread:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error"
    });
  }
});

// Student Modules API Routes

// GET student modules (requires student authentication)
app.get('/api/student/modules', (req, res) => {
  // Check if user is logged in and is a student
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;

  // Get student modules with module details
  const sql = `
    SELECT 
      m.id,
      m.module_code,
      m.module_name,
      m.description,
      m.credits,
      m.semester,
      m.year_level,
      m.module_file,
      m.status as module_status,
      m.created_by,
      sm.status as student_status,
      sm.enrollment_date,
      DATE_FORMAT(sm.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(sm.enrollment_date, '%Y-%m-%d') as formatted_enrollment_date
    FROM student_modules sm
    JOIN modules m ON sm.module_id = m.id
    WHERE sm.student_id = ?
    ORDER BY m.semester, m.year_level, m.module_code
  `;

  db.query(sql, [studentId], (err, modules) => {
    if (err) {
      console.error("Student modules fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    // Get student info from users and students tables - UPDATED
    const studentInfoSql = `
      SELECT 
        u.full_name,
        u.email,
        s.faculty_id,  -- Changed from s.program
        f.full_name as faculty_name,  -- Get faculty name from faculty table
        s.level,
        s.registration_number,
        s.phone,
        s.date_of_birth,
        s.gender
      FROM users u
      JOIN students s ON u.id = s.user_id
      LEFT JOIN faculty f ON s.faculty_id = f.id  -- LEFT JOIN to get faculty name
      WHERE u.id = ?
    `;

    db.query(studentInfoSql, [studentId], (err, studentInfoResult) => {
      if (err) {
        console.error("Student info fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      const studentInfo = studentInfoResult[0] || {};

      res.json({
        success: true,
        modules: modules,
        studentInfo: studentInfo
      });
    });
  });
});

// GET single module details for student
app.get('/api/student/modules/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const moduleId = req.params.id;
  const studentId = req.session.user.id;

  const sql = `
    SELECT 
      m.*,
      sm.status as student_status,
      sm.enrollment_date,
      DATE_FORMAT(sm.enrollment_date, '%Y-%m-%d') as formatted_enrollment_date,
      DATE_FORMAT(sm.created_at, '%Y-%m-%d %H:%i:%s') as enrollment_created_at
    FROM modules m
    JOIN student_modules sm ON m.id = sm.module_id
    WHERE m.id = ? AND sm.student_id = ?
  `;

  db.query(sql, [moduleId, studentId], (err, results) => {
    if (err) {
      console.error("Module details fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found or you are not enrolled"
      });
    }

    res.json({
      success: true,
      module: results[0]
    });
  });
});

// POST track module file download
app.post('/api/student/modules/:id/download', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const moduleId = req.params.id;
  const studentId = req.session.user.id;

  // Check if student is enrolled in this module
  const checkSql = `
    SELECT sm.id 
    FROM student_modules sm
    WHERE sm.student_id = ? AND sm.module_id = ?
  `;

  db.query(checkSql, [studentId, moduleId], (err, results) => {
    if (err) {
      console.error("Download check error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(403).json({
        success: false,
        message: "You are not enrolled in this module"
      });
    }

    // Log the download (you might want to create a downloads table)
    const logSql = `
      INSERT INTO module_downloads (student_id, module_id, downloaded_at)
      VALUES (?, ?, NOW())
    `;

    db.query(logSql, [studentId, moduleId], (err) => {
      if (err) {
        console.error("Download log error:", err);
        // Don't fail the request if logging fails
      }

      res.json({
        success: true,
        message: "Download logged successfully"
      });
    });
  });
});

// POST update module status (student can update their own status)
app.post('/api/student/modules/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const { status } = req.body;
  const moduleId = req.params.id;
  const studentId = req.session.user.id;

  // Validate status
  const validStatuses = ['enrolled', 'in-progress', 'completed'];
  if (!validStatuses.includes(status)) {
    return res.status(400).json({
      success: false,
      message: "Invalid status. Must be: enrolled, in-progress, or completed"
    });
  }

  // Update student module status
  const sql = `
    UPDATE student_modules 
    SET status = ?, updated_at = NOW()
    WHERE student_id = ? AND module_id = ?
  `;

  db.query(sql, [status, studentId, moduleId], (err, result) => {
    if (err) {
      console.error("Update module status error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found or you are not enrolled"
      });
    }

    res.json({
      success: true,
      message: "Module status updated successfully"
    });
  });
});
// app.js (Backend API Routes)
// Get student fees with structure and payment history - UPDATED
app.get('/api/student/fees', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;
  const currentDate = new Date().toISOString().split('T')[0];

  // Get student details - UPDATED with correct columns
  const studentSql = `
    SELECT 
      s.id as student_id,
      s.registration_number,
      s.faculty_id,  -- Changed from s.program
      s.level,
      s.year_of_study,
      s.phone,
      s.address,
      s.date_of_birth,
      s.gender,
      s.emergency_contact,
      u.full_name,
      u.email,
      u.profile_image,
      f.full_name as faculty_name  -- Get faculty name from faculty table
    FROM students s
    JOIN users u ON s.user_id = u.id
    LEFT JOIN faculty f ON s.faculty_id = f.id  -- LEFT JOIN to get faculty name
    WHERE u.id = ?
  `;

  db.query(studentSql, [studentId], (err, studentResult) => {
    if (err) {
      console.error("Student fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (studentResult.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Student not found"
      });
    }

    const student = studentResult[0];

    // Get fee structure applicable to this student - UPDATED
    const feeStructureSql = `
      SELECT 
        fs.id,
        fs.fee_name,
        fs.amount,
        fs.fee_type,
        fs.level,
        fs.is_active,
        fs.created_at,
        f.full_name as faculty_name,
        f.department,
        f.email as faculty_email,
        f.phone as faculty_phone
      FROM fee_structure fs
      LEFT JOIN faculty f ON fs.faculty_id = f.id
      WHERE (fs.level = ? OR fs.level = 'ALL' OR fs.level IS NULL) 
        AND (fs.faculty_id IS NULL OR fs.faculty_id = ? OR f.department = ? OR f.department IS NULL)  -- UPDATED condition
        AND fs.is_active = 1
      ORDER BY 
        CASE 
          WHEN fs.fee_type = 'TUITION' THEN 1
          WHEN fs.fee_type = 'REGISTRATION' THEN 2
          WHEN fs.fee_type = 'EXAMINATION' THEN 3
          WHEN fs.fee_type = 'LIBRARY' THEN 4
          WHEN fs.fee_type = 'LABORATORY' THEN 5
          WHEN fs.fee_type = 'ACCOMMODATION' THEN 6
          ELSE 7
        END,
        fs.fee_name
    `;

    db.query(feeStructureSql, [student.level, student.faculty_id, student.faculty_name], (err, feeStructureResult) => {
      if (err) {
        console.error("Fee structure fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Get student's fees with payments
      const feesSql = `
        SELECT 
          f.id,
          f.fee_structure_id,
          fs.fee_name,
          fs.fee_type,
          f.academic_year,
          f.semester,
          f.total_amount,
          f.paid_amount,
          f.balance,
          f.due_date,
          f.created_at,
          f.updated_at,
          DATE_FORMAT(f.due_date, '%Y-%m-%d') as formatted_due_date,
          DATE_FORMAT(f.created_at, '%Y-%m-%d') as created_date,
          CASE 
            WHEN f.due_date < CURDATE() AND f.balance > 0 THEN 'OVERDUE'
            WHEN f.balance = 0 THEN 'PAID'
            WHEN f.paid_amount > 0 AND f.balance > 0 THEN 'PARTIAL'
            ELSE 'PENDING'
          END as payment_status
        FROM fees f
        JOIN fee_structure fs ON f.fee_structure_id = fs.id
        WHERE f.student_id = ?
        ORDER BY f.academic_year DESC, f.semester DESC, f.due_date ASC
      `;

      db.query(feesSql, [student.student_id], (err, feesResult) => {
        if (err) {
          console.error("Fees fetch error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        // Get payment history for each fee
        const feeIds = feesResult.map(fee => fee.id);
        let payments = [];

        if (feeIds.length > 0) {
          const paymentsSql = `
            SELECT 
              p.id,
              p.fee_id,
              p.student_id,
              p.amount,
              p.payment_date,
              p.payment_method,
              p.receipt_number,
              p.received_by,
              p.image,
              p.created_at,
              DATE_FORMAT(p.payment_date, '%Y-%m-%d') as formatted_payment_date,
              DATE_FORMAT(p.created_at, '%Y-%m-%d %H:%i:%s') as created_datetime,
              CONCAT('REC-', LPAD(p.id, 6, '0')) as receipt_number_full,
              u.full_name as received_by_name
            FROM payments p
            LEFT JOIN users u ON p.received_by = u.id
            WHERE p.fee_id IN (?)
            ORDER BY p.payment_date DESC, p.created_at DESC
          `;

          db.query(paymentsSql, [feeIds], (err, paymentsResult) => {
            if (err) {
              console.error("Payments fetch error:", err);
              return res.status(500).json({
                success: false,
                message: "Database error"
              });
            }

            payments = paymentsResult;

            // Calculate summary statistics
            const totalFees = feesResult.reduce((sum, fee) => sum + parseFloat(fee.total_amount || 0), 0);
            const totalPaid = feesResult.reduce((sum, fee) => sum + parseFloat(fee.paid_amount || 0), 0);
            const totalBalance = feesResult.reduce((sum, fee) => sum + parseFloat(fee.balance || 0), 0);

            const overdueFees = feesResult.filter(fee =>
              new Date(fee.due_date) < new Date() && fee.balance > 0
            );
            const paidFees = feesResult.filter(fee => fee.payment_status === 'PAID');
            const pendingFees = feesResult.filter(fee => fee.payment_status === 'PENDING');
            const partialFees = feesResult.filter(fee => fee.payment_status === 'PARTIAL');

            // Organize fees with their payments
            const feesWithPayments = feesResult.map(fee => ({
              ...fee,
              payments: payments.filter(p => p.fee_id === fee.id)
            }));

            res.json({
              success: true,
              student: {
                ...student,
                full_name: student.full_name,
                registration_number: student.registration_number,
                faculty_name: student.faculty_name, // Use faculty_name instead of program
                level: student.level,
                profile_image: student.profile_image
              },
              feeStructure: feeStructureResult,
              fees: feesWithPayments,
              summary: {
                total_fees: totalFees.toFixed(2),
                total_paid: totalPaid.toFixed(2),
                total_balance: totalBalance.toFixed(2),
                overdue_count: overdueFees.length,
                paid_count: paidFees.length,
                pending_count: pendingFees.length,
                partial_count: partialFees.length,
                overdue_amount: overdueFees.reduce((sum, fee) => sum + parseFloat(fee.balance || 0), 0).toFixed(2),
                total_fee_items: feesResult.length
              }
            });
          });
        } else {
          // No fees yet
          res.json({
            success: true,
            student: {
              ...student,
              full_name: student.full_name,
              registration_number: student.registration_number,
              faculty_name: student.faculty_name, // Use faculty_name instead of program
              level: student.level
            },
            feeStructure: feeStructureResult,
            fees: [],
            summary: {
              total_fees: "0.00",
              total_paid: "0.00",
              total_balance: "0.00",
              overdue_count: 0,
              paid_count: 0,
              pending_count: 0,
              partial_count: 0,
              overdue_amount: "0.00",
              total_fee_items: 0
            }
          });
        }
      });
    });
  });
});

// Get detailed view of a single fee with all payments - UPDATED
app.get('/api/student/fees/:feeId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;
  const feeId = req.params.feeId;

  // Get fee details with structure and student info - UPDATED
  const feeSql = `
    SELECT 
      f.*,
      fs.fee_name,
      fs.fee_type,
      s.id as student_id,
      s.registration_number,
      s.faculty_id,  -- Changed from s.program
      s.level,
      s.year_of_study,
      u.full_name as student_name,
      u.email as student_email,
      u.profile_image as student_profile_image,
      fac.full_name as faculty_name,  -- Get faculty name
      DATE_FORMAT(f.due_date, '%Y-%m-%d') as formatted_due_date,
      DATE_FORMAT(f.created_at, '%Y-%m-%d') as created_date,
      CASE 
        WHEN f.due_date < CURDATE() AND f.balance > 0 THEN 'OVERDUE'
        WHEN f.balance = 0 THEN 'PAID'
        WHEN f.paid_amount > 0 AND f.balance > 0 THEN 'PARTIAL'
        ELSE 'PENDING'
      END as payment_status
    FROM fees f
    JOIN fee_structure fs ON f.fee_structure_id = fs.id
    JOIN students s ON f.student_id = s.id
    JOIN users u ON s.user_id = u.id
    LEFT JOIN faculty fac ON s.faculty_id = fac.id  -- Get faculty name
    WHERE f.id = ? AND u.id = ?
  `;

  db.query(feeSql, [feeId, studentId], (err, feeResult) => {
    if (err) {
      console.error("Fee details fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (feeResult.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Fee not found or unauthorized access"
      });
    }

    const fee = feeResult[0];

    // Get payment history for this fee
    const paymentsSql = `
      SELECT 
        p.*,
        DATE_FORMAT(p.payment_date, '%Y-%m-%d') as formatted_payment_date,
        DATE_FORMAT(p.created_at, '%Y-%m-%d %H:%i:%s') as created_datetime,
        CONCAT('REC-', LPAD(p.id, 6, '0')) as receipt_number_full,
        u.full_name as received_by_name,
        u.email as received_by_email
      FROM payments p
      LEFT JOIN users u ON p.received_by = u.id
      WHERE p.fee_id = ?
      ORDER BY p.payment_date DESC, p.created_at DESC
    `;

    db.query(paymentsSql, [feeId], (err, paymentsResult) => {
      if (err) {
        console.error("Payments fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Get fee structure details
      const feeStructureSql = `
        SELECT 
          fs.*,
          f.full_name as faculty_name,
          f.department,
          f.email as faculty_email
        FROM fee_structure fs
        LEFT JOIN faculty f ON fs.faculty_id = f.id
        WHERE fs.id = ?
      `;

      db.query(feeStructureSql, [fee.fee_structure_id], (err, feeStructureResult) => {
        if (err) {
          console.error("Fee structure details error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        res.json({
          success: true,
          fee: {
            ...fee,
            faculty_name: fee.faculty_name, // Add faculty_name to response
            fee_structure: feeStructureResult[0] || null,
            payments: paymentsResult,
            payment_history: paymentsResult.map(payment => ({
              ...payment,
              payment_date: payment.formatted_payment_date,
              receipt_number: payment.receipt_number_full
            }))
          }
        });
      });
    });
  });
});

// Get payment receipt - UPDATED
app.get('/api/student/payments/:paymentId/receipt', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;
  const paymentId = req.params.paymentId;

  const sql = `
    SELECT 
      p.id,
      p.fee_id,
      p.student_id,
      p.amount,
      p.payment_date,
      p.payment_method,
      p.receipt_number,
      p.received_by,
      p.image,
      p.created_at,
      f.fee_name,
      f.academic_year,
      f.semester,
      f.total_amount,
      f.paid_amount,
      f.balance,
      fs.fee_type,
      s.registration_number,
      s.faculty_id,  -- Changed from s.program
      s.level,
      u.full_name as student_name,
      u.email as student_email,
      fac.full_name as faculty_name,  -- Get faculty name
      DATE_FORMAT(p.payment_date, '%d-%b-%Y') as receipt_date,
      DATE_FORMAT(p.created_at, '%d-%b-%Y %h:%i %p') as receipt_time,
      CONCAT('REC-', LPAD(p.id, 6, '0')) as receipt_number_full,
      u2.full_name as received_by_name,
      u2.email as received_by_email
    FROM payments p
    JOIN fees f ON p.fee_id = f.id
    JOIN fee_structure fs ON f.fee_structure_id = fs.id
    JOIN students s ON f.student_id = s.id
    JOIN users u ON s.user_id = u.id
    LEFT JOIN faculty fac ON s.faculty_id = fac.id  -- Get faculty name
    LEFT JOIN users u2 ON p.received_by = u2.id
    WHERE p.id = ? AND u.id = ?
  `;

  db.query(sql, [paymentId, studentId], (err, result) => {
    if (err) {
      console.error("Receipt fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (result.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Receipt not found or unauthorized access"
      });
    }

    const receipt = result[0];

    // Format amounts
    receipt.amount_formatted = parseFloat(receipt.amount).toFixed(2);
    receipt.total_amount_formatted = parseFloat(receipt.total_amount).toFixed(2);
    receipt.paid_amount_formatted = parseFloat(receipt.paid_amount).toFixed(2);
    receipt.balance_formatted = parseFloat(receipt.balance).toFixed(2);

    // Use faculty_name instead of program
    receipt.program = receipt.faculty_name || receipt.faculty_id;

    // Calculate payment percentage
    receipt.payment_percentage = receipt.total_amount > 0
      ? ((receipt.paid_amount / receipt.total_amount) * 100).toFixed(2)
      : "0.00";

    res.json({
      success: true,
      receipt: receipt
    });
  });
});

// Get academic years and semesters for filters - UPDATED
app.get('/api/student/fees/filters', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;

  const sql = `
    SELECT 
      DISTINCT academic_year, semester
    FROM fees f
    JOIN students s ON f.student_id = s.id
    JOIN users u ON s.user_id = u.id
    WHERE u.id = ?
    ORDER BY academic_year DESC, semester DESC
  `;

  db.query(sql, [studentId], (err, result) => {
    if (err) {
      console.error("Filters fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    // Extract unique years and semesters
    const years = [...new Set(result.map(row => row.academic_year))];
    const semesters = [...new Set(result.map(row => row.semester))];

    res.json({
      success: true,
      years: years,
      semesters: semesters
    });
  });
});

// Get fee payment history - UPDATED
app.get('/api/student/fees/payment-history', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;
  const { year, semester, limit = 10 } = req.query;

  let sql = `
    SELECT 
      p.id,
      p.amount,
      p.payment_date,
      p.payment_method,
      p.receipt_number,
      p.created_at,
      f.fee_name,
      f.fee_type,
      f.academic_year,
      f.semester,
      CONCAT('REC-', LPAD(p.id, 6, '0')) as receipt_number_full,
      DATE_FORMAT(p.payment_date, '%d %b %Y') as formatted_date,
      DATE_FORMAT(p.created_at, '%d %b %Y %h:%i %p') as formatted_datetime,
      u2.full_name as received_by_name
    FROM payments p
    JOIN fees f ON p.fee_id = f.id
    JOIN students s ON f.student_id = s.id
    JOIN users u ON s.user_id = u.id
    LEFT JOIN users u2 ON p.received_by = u2.id
    WHERE u.id = ?
  `;

  const params = [studentId];

  if (year && year !== 'all') {
    sql += ` AND f.academic_year = ?`;
    params.push(year);
  }

  if (semester && semester !== 'all') {
    sql += ` AND f.semester = ?`;
    params.push(semester);
  }

  sql += ` ORDER BY p.payment_date DESC, p.created_at DESC LIMIT ?`;
  params.push(parseInt(limit));

  db.query(sql, params, (err, result) => {
    if (err) {
      console.error("Payment history fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    // Calculate summary
    const totalPayments = result.reduce((sum, payment) => sum + parseFloat(payment.amount || 0), 0);
    const recentPayments = result.slice(0, 5);

    res.json({
      success: true,
      payments: result,
      recent_payments: recentPayments,
      summary: {
        total_payments: result.length,
        total_amount: totalPayments.toFixed(2),
        average_payment: result.length > 0 ? (totalPayments / result.length).toFixed(2) : "0.00"
      }
    });
  });
});

// Get fee statistics and charts data - UPDATED
app.get('/api/student/fees/statistics', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;

  // Get fees by status
  const statusSql = `
    SELECT 
      CASE 
        WHEN f.due_date < CURDATE() AND f.balance > 0 THEN 'OVERDUE'
        WHEN f.balance = 0 THEN 'PAID'
        WHEN f.paid_amount > 0 AND f.balance > 0 THEN 'PARTIAL'
        ELSE 'PENDING'
      END as status,
      COUNT(*) as count,
      SUM(f.balance) as total_balance,
      SUM(f.paid_amount) as total_paid,
      SUM(f.total_amount) as total_amount
    FROM fees f
    JOIN students s ON f.student_id = s.id
    JOIN users u ON s.user_id = u.id
    WHERE u.id = ?
    GROUP BY 
      CASE 
        WHEN f.due_date < CURDATE() AND f.balance > 0 THEN 'OVERDUE'
        WHEN f.balance = 0 THEN 'PAID'
        WHEN f.paid_amount > 0 AND f.balance > 0 THEN 'PARTIAL'
        ELSE 'PENDING'
      END
  `;

  // Get fees by type
  const typeSql = `
    SELECT 
      fs.fee_type,
      COUNT(*) as count,
      SUM(f.total_amount) as total_amount,
      SUM(f.paid_amount) as total_paid,
      SUM(f.balance) as total_balance
    FROM fees f
    JOIN fee_structure fs ON f.fee_structure_id = fs.id
    JOIN students s ON f.student_id = s.id
    JOIN users u ON s.user_id = u.id
    WHERE u.id = ?
    GROUP BY fs.fee_type
    ORDER BY total_amount DESC
  `;

  // Get monthly payment trend
  const trendSql = `
    SELECT 
      DATE_FORMAT(p.payment_date, '%Y-%m') as month,
      COUNT(*) as payment_count,
      SUM(p.amount) as total_paid
    FROM payments p
    JOIN fees f ON p.fee_id = f.id
    JOIN students s ON f.student_id = s.id
    JOIN users u ON s.user_id = u.id
    WHERE u.id = ? 
      AND p.payment_date >= DATE_SUB(NOW(), INTERVAL 6 MONTH)
    GROUP BY DATE_FORMAT(p.payment_date, '%Y-%m')
    ORDER BY month
  `;

  db.query(statusSql, [studentId], (err, statusResult) => {
    if (err) {
      console.error("Status statistics error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    db.query(typeSql, [studentId], (err, typeResult) => {
      if (err) {
        console.error("Type statistics error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      db.query(trendSql, [studentId], (err, trendResult) => {
        if (err) {
          console.error("Trend statistics error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        // Format trend data for charts
        const trendData = trendResult.map(item => ({
          month: item.month,
          payment_count: item.payment_count,
          total_paid: parseFloat(item.total_paid || 0).toFixed(2)
        }));

        res.json({
          success: true,
          statistics: {
            by_status: statusResult,
            by_type: typeResult,
            payment_trend: trendData,
            summary: {
              total_fees_count: statusResult.reduce((sum, item) => sum + item.count, 0),
              total_amount_all: statusResult.reduce((sum, item) => sum + parseFloat(item.total_amount || 0), 0).toFixed(2),
              total_paid_all: statusResult.reduce((sum, item) => sum + parseFloat(item.total_paid || 0), 0).toFixed(2),
              total_balance_all: statusResult.reduce((sum, item) => sum + parseFloat(item.total_balance || 0), 0).toFixed(2)
            }
          }
        });
      });
    });
  });
});

// Get student profile with all related data
app.get('/api/student/profile', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;

  // Get student details with user info
  const sql = `
    SELECT 
      s.*,
      u.full_name,
      u.email,
      u.bio,
      u.profile_image,
      u.status,
      u.last_login,
      u.created_at as user_created,
      f.full_name as faculty_name,
      f.email as faculty_email,
      f.phone as faculty_phone,
      f.department,
      f.position,
      f.qualification,
      DATE_FORMAT(s.date_of_birth, '%Y-%m-%d') as date_of_birth,
      DATE_FORMAT(s.created_at, '%Y-%m-%d') as enrollment_date,
      DATE_FORMAT(s.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM students s
    JOIN users u ON s.user_id = u.id
    LEFT JOIN faculty f ON s.faculty_id = f.id
    WHERE u.id = ?
  `;

  db.query(sql, [studentId], (err, result) => {
    if (err) {
      console.error("Profile fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (result.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Student profile not found"
      });
    }

    const student = result[0];
    const faculty = result[0].faculty_name ? {
      full_name: result[0].faculty_name,
      email: result[0].faculty_email,
      phone: result[0].faculty_phone,
      department: result[0].department,
      position: result[0].position,
      qualification: result[0].qualification
    } : null;

    res.json({
      success: true,
      student: {
        ...student,
        // Clean up the data
        faculty_name: undefined,
        faculty_email: undefined,
        faculty_phone: undefined,
        department: undefined,
        position: undefined,
        qualification: undefined
      },
      faculty: faculty
    });
  });
});

// Update student profile
app.put('/api/student/profile', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;
  const {
    full_name,
    email,
    phone,
    address,
    date_of_birth,
    gender,
    emergency_contact,
    bio,
    level,
    year_of_study
  } = req.body;

  // Update users table
  const updateUserSql = `
    UPDATE users 
    SET 
      full_name = ?,
      email = ?,
      bio = ?,
      updated_at = NOW()
    WHERE id = ?
  `;

  db.query(updateUserSql, [full_name, email, bio, studentId], (err, userResult) => {
    if (err) {
      console.error("User update error:", err);
      return res.status(500).json({
        success: false,
        message: "Failed to update profile"
      });
    }

    // Update students table
    const updateStudentSql = `
      UPDATE students 
      SET 
        phone = ?,
        address = ?,
        date_of_birth = ?,
        gender = ?,
        emergency_contact = ?,
        level = ?,
        year_of_study = ?,
        updated_at = NOW()
      WHERE user_id = ?
    `;

    db.query(updateStudentSql, [
      phone,
      address,
      date_of_birth,
      gender,
      emergency_contact,
      level,
      year_of_study,
      studentId
    ], (err, studentResult) => {
      if (err) {
        console.error("Student update error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to update profile"
        });
      }

      // Get updated student data
      const getStudentSql = `
        SELECT 
          s.*,
          u.full_name,
          u.email,
          u.bio,
          u.profile_image,
          u.status,
          u.last_login,
          DATE_FORMAT(s.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
        FROM students s
        JOIN users u ON s.user_id = u.id
        WHERE u.id = ?
      `;

      db.query(getStudentSql, [studentId], (err, studentResult) => {
        if (err) {
          return res.status(500).json({
            success: false,
            message: "Failed to fetch updated profile"
          });
        }

        res.json({
          success: true,
          message: "Profile updated successfully",
          student: studentResult[0]
        });
      });
    });
  });
});
// Upload profile image
app.post('/api/student/profile/image', upload.single('profile_image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  if (!req.file) {
    return res.status(400).json({
      success: false,
      message: "No image file uploaded"
    });
  }

  const studentId = req.session.user.id;
  const filename = req.file.filename;

  // Update user profile image
  const sql = `
    UPDATE users 
    SET 
      profile_image = ?,
      updated_at = NOW()
    WHERE id = ?
  `;

  db.query(sql, [filename, studentId], (err, result) => {
    if (err) {
      console.error("Image update error:", err);
      return res.status(500).json({
        success: false,
        message: "Failed to update profile image"
      });
    }

    res.json({
      success: true,
      message: "Profile image updated successfully",
      profile_image: filename
    });
  });
});
// Change password
app.put('/api/student/change-password', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;
  const { current_password, new_password } = req.body;

  // Verify current password
  const verifySql = `
    SELECT password FROM users WHERE id = ?
  `;

  db.query(verifySql, [studentId], (err, result) => {
    if (err) {
      console.error("Password verify error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (result.length === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    const hashedPassword = result[0].password;

    // Verify current password
    bcrypt.compare(current_password, hashedPassword, (err, isMatch) => {
      if (err) {
        console.error("Password compare error:", err);
        return res.status(500).json({
          success: false,
          message: "Authentication error"
        });
      }

      if (!isMatch) {
        return res.status(400).json({
          success: false,
          message: "Current password is incorrect"
        });
      }

      // Hash new password
      bcrypt.hash(new_password, 10, (err, newHashedPassword) => {
        if (err) {
          console.error("Password hash error:", err);
          return res.status(500).json({
            success: false,
            message: "Password encryption error"
          });
        }

        // Update password
        const updateSql = `
          UPDATE users 
          SET 
            password = ?,
            updated_at = NOW()
          WHERE id = ?
        `;

        db.query(updateSql, [newHashedPassword, studentId], (err, result) => {
          if (err) {
            console.error("Password update error:", err);
            return res.status(500).json({
              success: false,
              message: "Failed to update password"
            });
          }

          res.json({
            success: true,
            message: "Password changed successfully"
          });
        });
      });
    });
  });
});


// STUDENT DASHBOARD - SIMPLIFIED VERSION - UPDATED
app.get('/api/student/dashboard', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const userId = req.session.user.id;

  // 1. First get basic student info - UPDATED
  const studentSql = `
    SELECT 
      s.id as student_id,
      s.registration_number,
      s.faculty_id,  -- Changed from s.program
      s.level,
      s.year_of_study,
      s.phone,
      u.full_name,
      u.email,
      u.profile_image,
      f.full_name as faculty_name  -- Get faculty name from faculty table
    FROM students s
    JOIN users u ON s.user_id = u.id
    LEFT JOIN faculty f ON s.faculty_id = f.id  -- LEFT JOIN to get faculty name
    WHERE u.id = ?
  `;

  db.query(studentSql, [userId], (err, studentResults) => {
    if (err) {
      console.error("Student SQL error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (studentResults.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Student not found"
      });
    }

    const student = studentResults[0];
    const studentId = student.student_id;

    // 2. Get module count
    const modulesSql = `
      SELECT COUNT(*) as total_modules,
             SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_modules,
             SUM(CASE WHEN status = 'enrolled' THEN 1 ELSE 0 END) as enrolled_modules
      FROM student_modules
      WHERE student_id = ?
    `;

    db.query(modulesSql, [studentId], (err, moduleResults) => {
      const moduleStats = moduleResults[0] || { total_modules: 0, completed_modules: 0, enrolled_modules: 0 };

      // 3. Get fee summary
      const feesSql = `
        SELECT 
          COALESCE(SUM(total_amount), 0) as total_fees,
          COALESCE(SUM(paid_amount), 0) as paid_fees,
          COALESCE(SUM(balance), 0) as pending_fees
        FROM fees
        WHERE student_id = ?
      `;

      db.query(feesSql, [studentId], (err, feeResults) => {
        const feeStats = feeResults[0] || { total_fees: 0, paid_fees: 0, pending_fees: 0 };

        // 4. Get recent payments (limit 3)
        const paymentsSql = `
          SELECT 
            p.amount,
            p.payment_date,
            p.payment_method,
            p.receipt_number,
            fs.fee_name
          FROM payments p
          JOIN fees f ON p.fee_id = f.id
          JOIN fee_structure fs ON f.fee_structure_id = fs.id
          WHERE p.student_id = ?
          ORDER BY p.payment_date DESC
          LIMIT 3
        `;

        db.query(paymentsSql, [studentId], (err, paymentResults) => {
          const payments = paymentResults || [];

          // 5. Get upcoming deadlines (fees due in next 30 days)
          const deadlinesSql = `
            SELECT 
              fs.fee_name,
              f.due_date,
              f.balance as amount_due
            FROM fees f
            JOIN fee_structure fs ON f.fee_structure_id = fs.id
            WHERE f.student_id = ?
              AND f.balance > 0
              AND f.due_date BETWEEN CURDATE() AND DATE_ADD(CURDATE(), INTERVAL 30 DAY)
            ORDER BY f.due_date ASC
            LIMIT 3
          `;

          db.query(deadlinesSql, [studentId], (err, deadlineResults) => {
            const deadlines = deadlineResults || [];

            // 6. Calculate progress percentages
            const academicProgress = moduleStats.total_modules > 0
              ? Math.round((moduleStats.completed_modules / moduleStats.total_modules) * 100)
              : 0;

            const paymentProgress = feeStats.total_fees > 0
              ? Math.round((feeStats.paid_fees / feeStats.total_fees) * 100)
              : 0;

            // 7. Prepare final response - UPDATED to use faculty_name
            const response = {
              success: true,
              student: {
                full_name: student.full_name,
                registration_number: student.registration_number,
                faculty_name: student.faculty_name,  // Use faculty_name instead of program
                level: student.level,
                year_of_study: student.year_of_study,
                phone: student.phone,
                email: student.email,
                profile_image: student.profile_image
              },
              statistics: {
                total_modules: moduleStats.total_modules || 0,
                completed_modules: moduleStats.completed_modules || 0,
                enrolled_modules: moduleStats.enrolled_modules || 0,
                pending_modules: (moduleStats.total_modules || 0) -
                  (moduleStats.completed_modules || 0) -
                  (moduleStats.enrolled_modules || 0),
                total_fees: feeStats.total_fees || 0,
                paid_fees: feeStats.paid_fees || 0,
                pending_fees: feeStats.pending_fees || 0,
                academic_progress: academicProgress,
                payment_progress: paymentProgress,
                gpa: "3.5" // Default GPA for now
              },
              recent_payments: payments,
              upcoming_deadlines: deadlines
            };

            res.json(response);
          });
        });
      });
    });
  });
});

// Performance trend endpoint
app.get('/api/student/performance-trend', (req, res) => {
  // Return mock performance data for now
  const trendData = [
    { month: 'Jan', score: 75, average: 68 },
    { month: 'Feb', score: 80, average: 72 },
    { month: 'Mar', score: 85, average: 70 },
    { month: 'Apr', score: 78, average: 75 },
    { month: 'May', score: 90, average: 78 },
    { month: 'Jun', score: 88, average: 80 }
  ];

  res.json({
    success: true,
    trend: trendData
  });
});

// ------------- STUDENT RESOLT MARKS --------- 

app.get('/api/student/results', (req, res) => {

  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;

  // ================= RESULTS QUERY =================
  const resultsSql = `
    SELECT 
      sr.id,
      sr.ca_score,
      sr.exam_score,
      sr.total_score,
      sr.grade,
      sr.remarks,
      sr.recorded_by,
      sr.recorded_at,

      m.module_name,
      m.module_code,
      m.credits,

      u.full_name AS recorded_by_name

    FROM student_results sr

    JOIN student_modules sm 
      ON sr.student_module_id = sm.id

    JOIN modules m 
      ON sm.module_id = m.id

    LEFT JOIN users u 
      ON sr.recorded_by = u.id

    WHERE sm.student_id = ?

    ORDER BY sr.recorded_at DESC
  `;

  // ================= GPA QUERY =================
  const gpaSql = `
    SELECT 
      SUM(
        CASE sr.grade
          WHEN 'A' THEN 4
          WHEN 'A-' THEN 3.7
          WHEN 'B+' THEN 3.5
          WHEN 'B' THEN 3
          WHEN 'B-' THEN 2.7
          WHEN 'C+' THEN 2.5
          WHEN 'C' THEN 2
          WHEN 'D' THEN 1
          ELSE 0
        END * m.credits
      ) / SUM(m.credits) AS GPA

    FROM student_results sr
    JOIN student_modules sm ON sr.student_module_id = sm.id
    JOIN modules m ON sm.module_id = m.id

    WHERE sm.student_id = ?
  `;

  db.query(resultsSql, [studentId], (err, results) => {

    if (err) {
      console.error(err);
      return res.status(500).json({ success: false });
    }

    db.query(gpaSql, [studentId], (err2, gpaResult) => {

      if (err2) {
        console.error(err2);
        return res.status(500).json({ success: false });
      }

      res.json({
        success: true,
        results,
        gpa: gpaResult[0].GPA || 0
      });

    });

  });

});




// Add this new endpoint to your existing backend
app.get('/api/student/module-details/:studentModuleId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;
  const { studentModuleId } = req.params;

  const sql = `
    SELECT 
      m.module_code,
      m.module_name,
      m.credits,
      m.semester,
      m.year_level,
      m.description,
      sm.status,
      sm.enrollment_date,
      CONCAT(u.first_name, ' ', u.last_name) as lecturer_name,
      u.email as lecturer_email
    FROM student_modules sm
    INNER JOIN modules m ON sm.module_id = m.id
    LEFT JOIN users u ON m.created_by = u.id
    WHERE sm.id = ? AND sm.student_id = ?
  `;

  db.query(sql, [studentModuleId, studentId], (err, result) => {
    if (err) {
      console.error(err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (result.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found or access denied"
      });
    }

    res.json({
      success: true,
      details: result[0]
    });
  });
});


// Get live classes for student
app.get('/api/student/live-classes', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Student access only"
    });
  }

  const studentId = req.session.user.id;

  // Get student's faculty and level
  const getStudentInfo = `
    SELECT faculty_id, level, year_of_study 
    FROM students 
    WHERE user_id = ?
  `;

  db.query(getStudentInfo, [studentId], (err, studentResult) => {
    if (err) {
      console.error("Error fetching student info:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (studentResult.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Student not found"
      });
    }

    const student = studentResult[0];

    // Get live classes for student's faculty OR classes for all faculties (faculty_id IS NULL)
    const sql = `
      SELECT 
        lc.*,
        m.module_code,
        m.module_name,
        m.credits as module_credits,
        u.full_name as lecturer_name,
        u.email as lecturer_email,
        f.full_name as faculty_name,
        f.department,
        DATE_FORMAT(lc.class_date, '%Y-%m-%d') as class_date,
        DATE_FORMAT(lc.start_time, '%H:%i:%s') as start_time,
        DATE_FORMAT(lc.end_time, '%H:%i:%s') as end_time,
        DATE_FORMAT(lc.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
        DATE_FORMAT(lc.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at,
        -- Add a field to identify if it's for all faculties
        CASE 
          WHEN lc.faculty_id IS NULL THEN 'All Faculties'
          ELSE f.full_name
        END as target_faculty,
        -- Calculate class status based on current time
        CASE 
          WHEN lc.status = 'cancelled' THEN 'cancelled'
          WHEN lc.class_date < CURDATE() THEN 'completed'
          WHEN lc.class_date = CURDATE() AND lc.end_time < CURTIME() THEN 'completed'
          WHEN lc.class_date = CURDATE() AND lc.start_time <= CURTIME() AND lc.end_time >= CURTIME() THEN 'ongoing'
          WHEN lc.class_date = CURDATE() AND lc.start_time > CURTIME() THEN 'scheduled'
          WHEN lc.class_date > CURDATE() THEN 'scheduled'
          ELSE lc.status
        END as calculated_status
      FROM live_classes lc
      LEFT JOIN modules m ON lc.module_id = m.id
      LEFT JOIN users u ON lc.lecturer_id = u.id
      LEFT JOIN faculty f ON lc.faculty_id = f.id
      WHERE (lc.faculty_id = ? OR lc.faculty_id IS NULL)  -- Include classes for all faculties
        AND lc.status IN ('scheduled', 'ongoing', 'completed', 'cancelled')
        AND lc.class_date >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)
      ORDER BY 
        -- Priority order: ongoing first, then scheduled, then others
        CASE 
          WHEN lc.class_date = CURDATE() AND lc.start_time <= CURTIME() AND lc.end_time >= CURTIME() THEN 1  -- Ongoing
          WHEN lc.class_date = CURDATE() AND lc.start_time > CURTIME() THEN 2  -- Today's scheduled
          WHEN lc.class_date > CURDATE() THEN 3  -- Future scheduled
          WHEN lc.class_date = CURDATE() AND lc.end_time < CURTIME() THEN 4  -- Today's completed
          WHEN lc.class_date < CURDATE() THEN 5  -- Past completed
          WHEN lc.status = 'cancelled' THEN 6  -- Cancelled
          ELSE 7
        END,
        lc.class_date ASC,
        lc.start_time ASC
    `;

    db.query(sql, [student.faculty_id], (err, classes) => {
      if (err) {
        console.error("Error fetching live classes:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Process classes to add the calculated status
      const processedClasses = classes.map(classItem => {
        // Use the calculated status from the query
        const status = classItem.calculated_status;

        return {
          ...classItem,
          status: status, // Override the status with calculated one
          // Add a flag to indicate if it's for all faculties
          is_for_all_faculties: classItem.faculty_id === null,
          // Add a display priority for frontend sorting if needed
          display_priority:
            status === 'ongoing' ? 1 :
              status === 'scheduled' ? 2 :
                status === 'completed' ? 3 :
                  status === 'cancelled' ? 4 : 5
        };
      });

      // Sort by priority and then by date
      const sortedClasses = processedClasses.sort((a, b) => {
        if (a.display_priority !== b.display_priority) {
          return a.display_priority - b.display_priority;
        }

        // If same priority, sort by date (upcoming first)
        const dateA = new Date(`${a.class_date}T${a.start_time}`);
        const dateB = new Date(`${b.class_date}T${b.start_time}`);

        // For ongoing and scheduled, show earliest first
        if (a.display_priority <= 2) {
          return dateA - dateB;
        }

        // For completed and cancelled, show latest first
        return dateB - dateA;
      });

      res.json({
        success: true,
        classes: sortedClasses
      });
    });
  });
});

// ======== BACKEND API ROUTES testimonials & partners =============

// Get all testimonials (public - no auth required)
app.get('/api/testimonials', (req, res) => {
  const sql = `
    SELECT 
      id,
      full_name,
      position,
      organization,
      photo,
      message,
      rating,
      DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM testimonials
    WHERE status = 'published'
    ORDER BY created_at DESC
    LIMIT 50
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Testimonials fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      data: results
    });
  });
});

// Get all partners (public - no auth required)
app.get('/api/partners', (req, res) => {
  const sql = `
    SELECT 
      id, 
      name, 
      logo, 
      website_url, 
      description,
      DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM partners
    WHERE status = 'active'
    ORDER BY created_at DESC
    LIMIT 50
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Partners fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      data: results
    });
  });
});

// ----------- NEWS MANAGEMENT API -----------

// Get all news (public - no auth required)
app.get('/api/news', (req, res) => {
  const sql = `
    SELECT id, title, slug, summary, content, image, author, 
           DATE_FORMAT(published_at, '%Y-%m-%d %H:%i:%s') as published_at,
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at
    FROM news 
    WHERE status = 'published'
    ORDER BY published_at DESC
    LIMIT 50
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Public news fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json({ success: true, data: results });
  });
});

// Get single news article by slug (public)
app.get('/api/news/:slug', (req, res) => {
  const sql = `
    SELECT id, title, slug, summary, content, image, author, 
           DATE_FORMAT(published_at, '%Y-%m-%d %H:%i:%s') as published_at,
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at
    FROM news 
    WHERE slug = ? AND status = 'published'
  `;

  db.query(sql, [req.params.slug], (err, results) => {
    if (err) {
      console.error("Single news fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Article not found"
      });
    }

    res.json({ success: true, data: results[0] });
  });
});



// Get all registrations
app.get("/api/admin/online-registrations", (req, res) => {
  const sql = `
    SELECT 
      id,
      first_name,
      last_name,
      email,
      phone,
      department,
      program,
      status,
      created_at
    FROM online_registrations
    ORDER BY created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Fetch registrations error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json(results);
  });
});

// Get single registration details
app.get("/api/admin/online-registrations/:id", (req, res) => {
  const { id } = req.params;

  const sql = `
    SELECT * FROM online_registrations 
    WHERE id = ?
  `;

  db.query(sql, [id], (err, results) => {
    if (err) {
      console.error("Fetch registration error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Registration not found"
      });
    }

    res.json(results[0]);
  });
});

// Update registration status
app.put("/api/admin/online-registrations/:id/status", (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  const sql = `
    UPDATE online_registrations 
    SET status = ? 
    WHERE id = ?
  `;

  db.query(sql, [status, id], (err, result) => {
    if (err) {
      console.error("Update status error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Status updated successfully"
    });
  });
});

// Send email response
app.post("/api/admin/online-registrations/:id/send-email", async (req, res) => {
  try {
    const { id } = req.params;
    const { subject, message } = req.body;

    // Validate input
    if (!subject || !message) {
      return res.status(400).json({
        success: false,
        message: "Subject and message are required"
      });
    }

    // Get registration details from database
    const sql = "SELECT * FROM online_registrations WHERE id = ?";
    db.query(sql, [id], async (err, results) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error occurred"
        });
      }

      if (results.length === 0) {
        return res.status(404).json({
          success: false,
          message: "Registration not found"
        });
      }

      const registration = results[0];
      const fullName = `${registration.first_name || ''} ${registration.middle_name || ''} ${registration.last_name || ''}`.trim();

      // Email options
      const mailOptions = {
        from: `"HANIKA Anglican Integrated Polytechnic" <${process.env.EMAIL_USER}>`,
        to: registration.email,
        subject: subject,
        html: `
          <!DOCTYPE html>
          <html>
          <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <style>
              body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                line-height: 1.6;
                color: #333;
                margin: 0;
                padding: 0;
              }
              .container {
                max-width: 600px;
                margin: 0 auto;
                background: #ffffff;
              }
              .header {
                background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                color: white;
                padding: 30px 20px;
                text-align: center;
              }
              .header h1 {
                margin: 0;
                font-size: 28px;
                font-weight: 600;
              }
              .header p {
                margin: 10px 0 0;
                opacity: 0.9;
                font-size: 16px;
              }
              .content {
                padding: 30px 20px;
                background: #f9f9f9;
              }
              .message-box {
                background: white;
                padding: 25px;
                border-radius: 10px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                border-left: 4px solid #4a0a6e;
              }
              .greeting {
                font-size: 18px;
                color: #4a0a6e;
                margin-bottom: 20px;
                font-weight: 600;
              }
              .message-content {
                font-size: 16px;
                color: #555;
                margin-bottom: 25px;
                white-space: pre-line;
              }
              .applicant-details {
                background: #f0f0f0;
                padding: 15px;
                border-radius: 8px;
                margin: 20px 0;
                font-size: 14px;
              }
              .applicant-details strong {
                color: #4a0a6e;
                display: inline-block;
                width: 100px;
              }
              .button {
                display: inline-block;
                padding: 12px 30px;
                background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                color: white;
                text-decoration: none;
                border-radius: 25px;
                font-weight: 600;
                margin-top: 20px;
              }
              .footer {
                background: #333;
                color: white;
                padding: 20px;
                text-align: center;
                font-size: 14px;
              }
              .footer a {
                color: #ffd700;
                text-decoration: none;
              }
              .signature {
                margin-top: 30px;
                padding-top: 20px;
                border-top: 2px solid #e0e0e0;
              }
            </style>
          </head>
          <body>
            <div class="container">
              <div class="header">
                <h1>HANIKA Anglican Integrated Polytechnic Office</h1>
                <p>Application Communication</p>
              </div>
              
              <div class="content">
                <div class="message-box">
                  <div class="greeting">
                    Dear ${fullName || 'Applicant'},
                  </div>
                  
                  <div class="message-content">
                    ${message.replace(/\n/g, '<br>')}
                  </div>
                  
                  <div class="applicant-details">
                    <p><strong>Application ID:</strong> ${registration.registration_number || registration.id}</p>
                    <p><strong>Program:</strong> ${registration.program || 'Not specified'}</p>
                    <p><strong>Department:</strong> ${registration.department || 'Not specified'}</p>
                    <p><strong>Date Applied:</strong> ${new Date(registration.created_at).toLocaleDateString()}</p>
                  </div>
                  
                  <div class="signature">
                    <p>Best regards,</p>
                    <p><strong>Admissions Committee</strong></p>
                    <p>HANIKA Anglican Integrated Polytechnic Office</p>
                    <p>Email: admissions@university.ac.ug</p>
                    <p>Tel: +250 788 876 460</p>
                  </div>
                </div>
              </div>
              
              <div class="footer">
                <p>© ${new Date().getFullYear()} University. All rights reserved.</p>
                <p>This is an automated message, please do not reply directly to this email.</p>
                <p><a href="#">Contact Us</a> | <a href="#">Privacy Policy</a></p>
              </div>
            </div>
          </body>
          </html>
        `,
        // Plain text version for email clients that don't support HTML
        text: `
Dear ${fullName || 'Applicant'},

${message}

Application Details:
- Application ID: ${registration.registration_number || registration.id}
- Program: ${registration.program || 'Not specified'}
- Department: ${registration.department || 'Not specified'}
- Date Applied: ${new Date(registration.created_at).toLocaleDateString()}

Best regards,
Admissions Committee
HANIKA Anglican Integrated Polytechnic Office
        `
      };

      // Send email
      await transporter.sendMail(mailOptions);

      // Log email in database (optional)
      const logSql = `
        INSERT INTO email_logs 
        (registration_id, recipient_email, subject, sent_at) 
        VALUES (?, ?, ?, NOW())
      `;
      db.query(logSql, [id, registration.email, subject], (logErr) => {
        if (logErr) {
          console.error("Failed to log email:", logErr);
        }
      });

      res.json({
        success: true,
        message: "Email sent successfully"
      });
    });
  } catch (error) {
    console.error("Email sending error:", error);
    res.status(500).json({
      success: false,
      message: "Failed to send email: " + error.message
    });
  }
});


// Update registration (full update)
app.put("/api/admin/online-registrations/:id", (req, res) => {
  const { id } = req.params;
  const updateData = req.body;

  // Build dynamic SQL query
  const fields = Object.keys(updateData).map(field => `${field} = ?`).join(', ');
  const values = Object.values(updateData);
  values.push(id); // Add id for WHERE clause

  const sql = `
    UPDATE online_registrations 
    SET ${fields}
    WHERE id = ?
  `;

  db.query(sql, values, (err, result) => {
    if (err) {
      console.error("Update registration error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      message: "Registration updated successfully"
    });
  });
});


// Online registration route with email confirmation
app.post('/api/online-registration', upload.fields([
  { name: 'picture', maxCount: 1 },
  { name: 'last_report_pdf', maxCount: 1 },
  { name: 'ple_results_pdf', maxCount: 1 },
  { name: 'olevel_results_pdf', maxCount: 1 },
  { name: 'bank_slip_pdf', maxCount: 1 }
]), async (req, res) => {
  try {
    const {
      first_name,
      middle_name,
      last_name,
      gender,
      marital_status,
      date_of_birth,
      place_of_birth,
      nationality,
      id_or_passport_no,
      id_issued_at,
      religion,
      email,
      phone,
      province,
      academic_year,
      department,
      program,
      study_mode,
      class_year,
      intake,
      father_name,
      father_id_no,
      father_contact,
      mother_name,
      mother_id_no,
      mother_contact,
      guardian_name,
      guardian_relationship,
      guardian_id_no,
      guardian_contact,
      last_school_attended,
      academic_period,
      combination,
      grade,
      aggregate,
      examination_authority,
      exp1_organisation,
      exp1_period,
      exp1_job_nature,
      exp2_organisation,
      exp2_period,
      exp2_job_nature,
      sponsor_name,
      sponsor_contact,
      ref1_name,
      ref1_occupation,
      ref1_contact,
      ref2_name,
      ref2_occupation,
      ref2_contact,
      ref3_name,
      ref3_occupation,
      ref3_contact,
      status = 'pending'
    } = req.body;

    // Get uploaded files
    const picture = req.files['picture'] ? req.files['picture'][0].filename : null;
    const last_report_pdf = req.files['last_report_pdf'] ? req.files['last_report_pdf'][0].filename : null;
    const ple_results_pdf = req.files['ple_results_pdf'] ? req.files['ple_results_pdf'][0].filename : null;
    const olevel_results_pdf = req.files['olevel_results_pdf'] ? req.files['olevel_results_pdf'][0].filename : null;
    const bank_slip_pdf = req.files['bank_slip_pdf'] ? req.files['bank_slip_pdf'][0].filename : null;

    // Generate registration number
    const registrationNumber = 'REG' + Date.now().toString().slice(-8) + '-' + Math.random().toString(36).substring(2, 6).toUpperCase();
    const fullName = `${first_name} ${middle_name ? middle_name + ' ' : ''}${last_name}`.trim();

    // Insert into database
    const sql = `
      INSERT INTO online_registrations (
        registration_number, picture, first_name, middle_name, last_name, gender, marital_status,
        date_of_birth, place_of_birth, nationality, id_or_passport_no,
        id_issued_at, religion, email, phone, province, academic_year,
        department, program, study_mode, class_year, intake, father_name,
        father_id_no, father_contact, mother_name, mother_id_no, mother_contact,
        guardian_name, guardian_relationship, guardian_id_no, guardian_contact,
        last_school_attended, academic_period, combination, grade, aggregate,
        examination_authority, exp1_organisation, exp1_period, exp1_job_nature,
        exp2_organisation, exp2_period, exp2_job_nature, sponsor_name,
        sponsor_contact, ref1_name, ref1_occupation, ref1_contact, ref2_name,
        ref2_occupation, ref2_contact, ref3_name, ref3_occupation, ref3_contact,
        last_report_pdf, ple_results_pdf, olevel_results_pdf, bank_slip_pdf,
        status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
    `;

    const values = [
      registrationNumber, picture, first_name, middle_name, last_name, gender, marital_status,
      date_of_birth, place_of_birth, nationality, id_or_passport_no,
      id_issued_at, religion, email, phone, province, academic_year || new Date().getFullYear().toString(),
      department, program, study_mode, class_year, intake, father_name,
      father_id_no, father_contact, mother_name, mother_id_no, mother_contact,
      guardian_name, guardian_relationship, guardian_id_no, guardian_contact,
      last_school_attended, academic_period, combination, grade, aggregate,
      examination_authority, exp1_organisation, exp1_period, exp1_job_nature,
      exp2_organisation, exp2_period, exp2_job_nature, sponsor_name,
      sponsor_contact, ref1_name, ref1_occupation, ref1_contact, ref2_name,
      ref2_occupation, ref2_contact, ref3_name, ref3_occupation, ref3_contact,
      last_report_pdf, ple_results_pdf, olevel_results_pdf, bank_slip_pdf,
      status
    ];

    db.query(sql, values, async (err, result) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error",
          error: err.message,
          sqlError: err
        });
      }

      const registrationId = result.insertId;

      // Send confirmation email to applicant
      try {
        // Email to applicant
        const applicantMailOptions = {
          from: `"HAIP Admissions Office" <${process.env.EMAIL_USER}>`,
          to: email,
          subject: "Application Received - HAIP Online Registration",
          html: `
            <!DOCTYPE html>
            <html>
            <head>
              <meta charset="UTF-8">
              <meta name="viewport" content="width=device-width, initial-scale=1.0">
              <style>
                body {
                  font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                  line-height: 1.6;
                  color: #333;
                  margin: 0;
                  padding: 0;
                }
                .container {
                  max-width: 600px;
                  margin: 0 auto;
                  background: #ffffff;
                }
                .header {
                  background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                  color: white;
                  padding: 30px 20px;
                  text-align: center;
                }
                .header h1 {
                  margin: 0;
                  font-size: 28px;
                  font-weight: 600;
                }
                .header p {
                  margin: 10px 0 0;
                  opacity: 0.9;
                  font-size: 16px;
                }
                .content {
                  padding: 30px 20px;
                  background: #f9f9f9;
                }
                .success-box {
                  background: white;
                  padding: 25px;
                  border-radius: 10px;
                  box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                  border-left: 4px solid #4a0a6e;
                }
                .greeting {
                  font-size: 20px;
                  color: #4a0a6e;
                  margin-bottom: 20px;
                  font-weight: 600;
                }
                .reg-number {
                  background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                  color: white;
                  padding: 15px;
                  border-radius: 8px;
                  text-align: center;
                  font-size: 24px;
                  font-weight: 700;
                  letter-spacing: 2px;
                  margin: 20px 0;
                }
                .info-grid {
                  display: grid;
                  grid-template-columns: 1fr 1fr;
                  gap: 15px;
                  margin: 20px 0;
                }
                .info-item {
                  background: #f8f9fa;
                  padding: 15px;
                  border-radius: 8px;
                }
                .info-label {
                  font-size: 12px;
                  color: #666;
                  text-transform: uppercase;
                  margin-bottom: 5px;
                }
                .info-value {
                  font-size: 16px;
                  color: #333;
                  font-weight: 600;
                }
                .documents-list {
                  background: #f8f9fa;
                  padding: 15px;
                  border-radius: 8px;
                  margin: 20px 0;
                }
                .document-item {
                  display: flex;
                  align-items: center;
                  gap: 10px;
                  padding: 8px 0;
                  border-bottom: 1px solid #e0e0e0;
                }
                .document-item:last-child {
                  border-bottom: none;
                }
                .status-badge {
                  display: inline-block;
                  padding: 5px 15px;
                  background: #ffc107;
                  color: #333;
                  border-radius: 20px;
                  font-size: 14px;
                  font-weight: 600;
                }
                .button {
                  display: inline-block;
                  padding: 12px 30px;
                  background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
                  color: white;
                  text-decoration: none;
                  border-radius: 25px;
                  font-weight: 600;
                  margin: 20px 0;
                }
                .footer {
                  background: #333;
                  color: white;
                  padding: 20px;
                  text-align: center;
                  font-size: 14px;
                }
                .footer a {
                  color: #ffd700;
                  text-decoration: none;
                }
                .warning {
                  background: #fff3cd;
                  border: 1px solid #ffeeba;
                  color: #856404;
                  padding: 15px;
                  border-radius: 5px;
                  margin-top: 20px;
                  font-size: 14px;
                }
              </style>
            </head>
            <body>
              <div class="container">
                <div class="header">
                  <h1>🎓 Application Received!</h1>
                  <p>HAIP Online Registration System</p>
                </div>
                
                <div class="content">
                  <div class="success-box">
                    <div class="greeting">
                      Dear ${fullName},
                    </div>
                    
                    <p>Thank you for submitting your application to HAIP. We have successfully received your registration and it is now being processed.</p>
                    
                    <div class="reg-number">
                      ${registrationNumber}
                    </div>
                    
                    <p style="text-align: center; margin-top: 0;">
                      <strong>Your Application Registration Number</strong><br>
                      <span style="font-size: 14px; color: #666;">Please keep this number for future reference</span>
                    </p>

                    <h3 style="color: #4a0a6e;">Application Summary</h3>
                    
                    <div class="info-grid">
                      <div class="info-item">
                        <div class="info-label">Full Name</div>
                        <div class="info-value">${fullName}</div>
                      </div>
                      <div class="info-item">
                        <div class="info-label">Email</div>
                        <div class="info-value">${email}</div>
                      </div>
                      <div class="info-item">
                        <div class="info-label">Phone</div>
                        <div class="info-value">${phone || 'Not provided'}</div>
                      </div>
                      <div class="info-item">
                        <div class="info-label">Department</div>
                        <div class="info-value">${department || 'Not specified'}</div>
                      </div>
                      <div class="info-item">
                        <div class="info-label">Program</div>
                        <div class="info-value">${program || 'Not specified'}</div>
                      </div>
                      <div class="info-item">
                        <div class="info-label">Study Mode</div>
                        <div class="info-value">${study_mode || 'Not specified'}</div>
                      </div>
                      <div class="info-item">
                        <div class="info-label">Status</div>
                        <div class="info-value">
                          <span class="status-badge">Pending Review</span>
                        </div>
                      </div>
                      <div class="info-item">
                        <div class="info-label">Submission Date</div>
                        <div class="info-value">${new Date().toLocaleDateString()}</div>
                      </div>
                    </div>

                    <h3 style="color: #4a0a6e;">Documents Submitted</h3>
                    <div class="documents-list">
                      ${picture ? '<div class="document-item">✓ Profile Picture</div>' : ''}
                      ${last_report_pdf ? '<div class="document-item">✓ Last Report</div>' : ''}
                      ${ple_results_pdf ? '<div class="document-item">✓ PLE Results</div>' : ''}
                      ${olevel_results_pdf ? '<div class="document-item">✓ O-Level Results</div>' : ''}
                      ${bank_slip_pdf ? '<div class="document-item">✓ Bank Slip</div>' : ''}
                      ${!picture && !last_report_pdf && !ple_results_pdf && !olevel_results_pdf && !bank_slip_pdf ?
              '<div class="document-item">No documents uploaded</div>' : ''}
                    </div>

                    <h3 style="color: #4a0a6e;">Next Steps</h3>
                    <ol style="margin-bottom: 20px;">
                      <li>Your application will be reviewed by our admissions committee</li>
                      <li>You will receive an email notification once your application status is updated</li>
                      <li>If approved, you will receive further instructions for enrollment</li>
                      <li>You can check your application status using your registration number</li>
                    </ol>

                    <div style="text-align: center;">
                      <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/application-status?reg=${registrationNumber}" class="button">
                        Check Application Status
                      </a>
                    </div>

                    <div class="warning">
                      <strong>📝 Important Information:</strong>
                      <ul style="margin: 10px 0 0 0; padding-left: 20px;">
                        <li>Please save your registration number: <strong>${registrationNumber}</strong></li>
                        <li>Processing time may take 3-5 business days</li>
                        <li>Ensure all your documents are valid and legible</li>
                        <li>Contact admissions@haip.edu if you have any questions</li>
                      </ul>
                    </div>
                  </div>
                </div>
                
                <div class="footer">
                  <p>© ${new Date().getFullYear()} HAIP - Higher Academy of Innovation and Progress. All rights reserved.</p>
                  <p>This is an automated confirmation email. Please do not reply directly to this message.</p>
                  <p>
                    <a href="#">About HAIP</a> | 
                    <a href="#">Admissions Office</a> | 
                    <a href="#">Contact Us</a> | 
                    <a href="#">Privacy Policy</a>
                  </p>
                  <p style="font-size: 12px; margin-top: 15px;">
                    HAIP Admissions Office<br>
                    Email: admissions@haip.edu | Tel: +256 700 000 000
                  </p>
                </div>
              </div>
            </body>
            </html>
          `,
          // Plain text version
          text: `
APPLICATION RECEIVED - HAIP Online Registration

Dear ${fullName},

Thank you for submitting your application to HAIP. We have successfully received your registration and it is now being processed.

Your Application Registration Number: ${registrationNumber}
Please keep this number for future reference.

APPLICATION SUMMARY:
- Full Name: ${fullName}
- Email: ${email}
- Phone: ${phone || 'Not provided'}
- Department: ${department || 'Not specified'}
- Program: ${program || 'Not specified'}
- Study Mode: ${study_mode || 'Not specified'}
- Status: Pending Review
- Submission Date: ${new Date().toLocaleDateString()}

DOCUMENTS SUBMITTED:
${picture ? '- Profile Picture' : ''}
${last_report_pdf ? '- Last Report' : ''}
${ple_results_pdf ? '- PLE Results' : ''}
${olevel_results_pdf ? '- O-Level Results' : ''}
${bank_slip_pdf ? '- Bank Slip' : ''}

NEXT STEPS:
1. Your application will be reviewed by our admissions committee
2. You will receive an email notification once your application status is updated
3. If approved, you will receive further instructions for enrollment
4. You can check your application status using your registration number

Check your application status: ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/application-status?reg=${registrationNumber}

IMPORTANT INFORMATION:
- Please save your registration number: ${registrationNumber}
- Processing time may take 3-5 business days
- Ensure all your documents are valid and legible
- Contact admissions@haip.edu if you have any questions

Best regards,
HAIP Admissions Office
          `
        };

        await transporter.sendMail(applicantMailOptions);
        console.log(`Confirmation email sent to ${email}`);

        // Send notification to admissions office (optional)
        const adminMailOptions = {
          from: `"HAIP System" <${process.env.EMAIL_USER}>`,
          to: process.env.ADMIN_EMAIL || process.env.EMAIL_USER,
          subject: "New Online Registration Submitted",
          html: `
            <h2>New Application Received</h2>
            <p><strong>Registration Number:</strong> ${registrationNumber}</p>
            <p><strong>Applicant:</strong> ${fullName}</p>
            <p><strong>Email:</strong> ${email}</p>
            <p><strong>Phone:</strong> ${phone}</p>
            <p><strong>Department:</strong> ${department}</p>
            <p><strong>Program:</strong> ${program}</p>
            <p><strong>Submission Time:</strong> ${new Date().toLocaleString()}</p>
            <p><a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/admin/online-registrations/${registrationId}">View Application</a></p>
          `
        };

        await transporter.sendMail(adminMailOptions);
        console.log("Admin notification sent");

      } catch (emailErr) {
        console.error("Error sending confirmation email:", emailErr);
        // Don't fail the registration if email fails
      }

      res.json({
        success: true,
        message: "Registration submitted successfully! A confirmation email has been sent to your email address.",
        registrationNumber: registrationNumber,
        registrationId: result.insertId,
        emailSent: true
      });
    });
  } catch (error) {
    console.error("Server error:", error);
    res.status(500).json({
      success: false,
      message: "Server error",
      error: error.message
    });
  }
});

// Optional: Endpoint to check application status
app.get('/api/application-status/:registrationNumber', (req, res) => {
  const { registrationNumber } = req.params;

  const sql = "SELECT * FROM online_registrations WHERE registration_number = ?";

  db.query(sql, [registrationNumber], (err, results) => {
    if (err) {
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Application not found"
      });
    }

    const application = results[0];

    res.json({
      success: true,
      data: {
        registration_number: application.registration_number,
        full_name: `${application.first_name} ${application.middle_name ? application.middle_name + ' ' : ''}${application.last_name}`,
        email: application.email,
        department: application.department,
        program: application.program,
        status: application.status,
        submitted_at: application.created_at
      }
    });
  });
});

// Optional: Resend confirmation email
app.post('/api/resend-confirmation/:registrationNumber', async (req, res) => {
  try {
    const { registrationNumber } = req.params;

    const sql = "SELECT * FROM online_registrations WHERE registration_number = ?";

    db.query(sql, [registrationNumber], async (err, results) => {
      if (err || results.length === 0) {
        return res.status(404).json({
          success: false,
          message: "Application not found"
        });
      }

      const application = results[0];
      const fullName = `${application.first_name} ${application.middle_name ? application.middle_name + ' ' : ''}${application.last_name}`;

      // Resend confirmation email
      const mailOptions = {
        from: `"HAIP Admissions" <${process.env.EMAIL_USER}>`,
        to: application.email,
        subject: "Application Confirmation - HAIP",
        html: `
          <h2>Application Confirmation</h2>
          <p>Dear ${fullName},</p>
          <p>Your application registration number is: <strong>${application.registration_number}</strong></p>
          <p>Current status: <strong>${application.status}</strong></p>
          <p>Submitted on: ${new Date(application.created_at).toLocaleDateString()}</p>
        `
      };

      await transporter.sendMail(mailOptions);

      res.json({
        success: true,
        message: "Confirmation email resent successfully"
      });
    });
  } catch (error) {
    console.error("Resend error:", error);
    res.status(500).json({
      success: false,
      message: "Failed to resend email"
    });
  }
});

// Get active announcements
app.get("/api/announcements", (req, res) => {
  const sql = `
    SELECT id, title, message, audience, created_at
    FROM announcements
    WHERE is_active = 1
    ORDER BY created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Announcements error:", err);
      return res.status(500).json({ success: false });
    }
    res.json(results);
  });
});

// Get lecturer modules
app.get('/api/lecturer/modules', (req, res) => {
  // Check if user is logged in and is a lecturer
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;

  // Get lecturer modules from lecturer_modules table
  const sql = `
    SELECT 
      m.id,
      m.module_code,
      m.module_name,
      m.description,
      m.credits,
      m.semester,
      m.year_level,
      m.module_file,
      m.status,
      m.faculty_id,
      m.created_by,
      m.created_at,
      m.updated_at,
      lm.is_primary,
      DATE_FORMAT(lm.assigned_at, '%Y-%m-%d %H:%i:%s') as assigned_at,
      (SELECT COUNT(*) FROM student_modules WHERE module_id = m.id) as student_count
    FROM lecturer_modules lm
    JOIN modules m ON lm.module_id = m.id
    WHERE lm.lecturer_id = ?
    ORDER BY m.semester, m.year_level, m.module_code
  `;

  db.query(sql, [lecturerId], (err, modules) => {
    if (err) {
      console.error("Lecturer modules fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    // Get lecturer info from users table
    const lecturerInfoSql = `
      SELECT 
        u.full_name,
        u.email,
        u.faculty_id,
        f.department,
        f.position,
        f.phone,
        f.qualification
      FROM users u
      LEFT JOIN faculty f ON u.faculty_id = f.id
      WHERE u.id = ?
    `;

    db.query(lecturerInfoSql, [lecturerId], (err, lecturerInfoResult) => {
      if (err) {
        console.error("Lecturer info fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      const lecturerInfo = lecturerInfoResult[0] || {};

      res.json({
        success: true,
        modules: modules,
        lecturerInfo: lecturerInfo
      });
    });
  });
});

// Get single module details
app.get('/api/lecturer/modules/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.id;

  const sql = `
    SELECT 
      m.*,
      lm.is_primary,
      DATE_FORMAT(lm.assigned_at, '%Y-%m-%d %H:%i:%s') as assigned_at,
      (SELECT COUNT(*) FROM student_modules WHERE module_id = m.id) as student_count
    FROM modules m
    JOIN lecturer_modules lm ON m.id = lm.module_id
    WHERE m.id = ? AND lm.lecturer_id = ?
  `;

  db.query(sql, [moduleId, lecturerId], (err, results) => {
    if (err) {
      console.error("Module fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Module not found or not assigned to you"
      });
    }

    res.json({
      success: true,
      module: results[0]
    });
  });
});

// Get students enrolled in a module
app.get('/api/lecturer/modules/:id/students', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.id;

  // First verify lecturer is assigned to this module
  const verifySql = `
    SELECT 1 FROM lecturer_modules 
    WHERE module_id = ? AND lecturer_id = ?
  `;

  db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
    if (err || verifyResults.length === 0) {
      return res.status(403).json({
        success: false,
        message: "You are not assigned to this module"
      });
    }

    // Get students enrolled in this module
    const studentsSql = `
      SELECT 
        sm.student_id,
        sm.status,
        DATE_FORMAT(sm.enrollment_date, '%Y-%m-%d') as enrollment_date,
        DATE_FORMAT(sm.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
        u.full_name,
        u.email
      FROM student_modules sm
      JOIN users u ON sm.student_id = u.id
      WHERE sm.module_id = ?
      ORDER BY u.full_name
    `;

    db.query(studentsSql, [moduleId], (err, students) => {
      if (err) {
        console.error("Students fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        students: students
      });
    });
  });
});

// Get all students (for assignment dropdown)
app.get('/api/lecturer/students', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;

  // Get all students who are not enrolled in lecturer's modules yet
  const sql = `
    SELECT 
      u.id,
      u.full_name,
      u.email,
      u.created_at
    FROM users u
    WHERE u.role = 'student' AND u.status = 'active'
    ORDER BY u.full_name
  `;

  db.query(sql, [lecturerId], (err, students) => {
    if (err) {
      console.error("Students fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      students: students
    });
  });
});

// Get available students for a module (not yet enrolled)
app.get('/api/lecturer/modules/:id/available-students', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.id;

  // Verify lecturer is assigned to this module
  const verifySql = `
    SELECT 1 FROM lecturer_modules 
    WHERE module_id = ? AND lecturer_id = ?
  `;

  db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
    if (err || verifyResults.length === 0) {
      return res.status(403).json({
        success: false,
        message: "You are not assigned to this module"
      });
    }

    // Get students not enrolled in this module
    const studentsSql = `
      SELECT 
        u.id,
        u.full_name,
        u.email,
        u.created_at
      FROM users u
      WHERE u.role = 'student' 
        AND u.status = 'active'
        AND u.id NOT IN (
          SELECT student_id 
          FROM student_modules 
          WHERE module_id = ?
        )
      ORDER BY u.full_name
    `;

    db.query(studentsSql, [moduleId], (err, students) => {
      if (err) {
        console.error("Available students fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        students: students
      });
    });
  });
});

// Assign module to student
app.post('/api/lecturer/modules/:id/assign', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.id;
  const { student_id, status } = req.body;

  // Validate input
  if (!student_id) {
    return res.status(400).json({
      success: false,
      message: "Student ID is required"
    });
  }

  // Get lecturer details for email signature
  const getLecturerSql = "SELECT full_name, email FROM users WHERE id = ?";

  db.query(getLecturerSql, [lecturerId], (err, lecturerResults) => {
    if (err) {
      console.error("Lecturer fetch error:", err);
    }
    const lecturer = lecturerResults && lecturerResults.length > 0 ? lecturerResults[0] : { full_name: 'Lecturer', email: '' };

    // Verify lecturer is assigned to this module and get module details
    const verifySql = `
      SELECT lm.*, m.module_code, m.module_name, m.credits
      FROM lecturer_modules lm
      JOIN modules m ON lm.module_id = m.id
      WHERE lm.module_id = ? AND lm.lecturer_id = ?
    `;

    db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
      if (err) {
        console.error("Verification error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (verifyResults.length === 0) {
        return res.status(403).json({
          success: false,
          message: "You are not assigned to this module"
        });
      }

      const module = verifyResults[0];

      // Check if student exists and is active - get student details
      const studentSql = `
        SELECT id, full_name, email FROM users 
        WHERE id = ? AND role = 'student' AND status = 'active'
      `;

      db.query(studentSql, [student_id], (err, studentResults) => {
        if (err) {
          console.error("Student check error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        if (studentResults.length === 0) {
          return res.status(400).json({
            success: false,
            message: "Invalid student or student is not active"
          });
        }

        const student = studentResults[0];

        // Check if student is already enrolled in this module
        const checkEnrollmentSql = `
          SELECT id FROM student_modules 
          WHERE module_id = ? AND student_id = ?
        `;

        db.query(checkEnrollmentSql, [moduleId, student_id], (err, enrollmentResults) => {
          if (err) {
            console.error("Enrollment check error:", err);
            return res.status(500).json({
              success: false,
              message: "Database error"
            });
          }

          if (enrollmentResults.length > 0) {
            return res.status(400).json({
              success: false,
              message: "Student is already enrolled in this module"
            });
          }

          // Assign module to student
          const assignSql = `
            INSERT INTO student_modules (student_id, module_id, status, enrollment_date, created_at)
            VALUES (?, ?, ?, CURDATE(), NOW())
          `;

          db.query(assignSql, [student_id, moduleId, status || 'enrolled'], (err, result) => {
            if (err) {
              console.error("Assignment error:", err);
              return res.status(500).json({
                success: false,
                message: "Failed to assign module to student"
              });
            }

            // Send email notifications
            sendAssignmentEmails(student, module, lecturer, result.insertId);

            res.json({
              success: true,
              message: "Module successfully assigned to student",
              assignment_id: result.insertId,
              emailsSent: true
            });
          });
        });
      });
    });
  });
});

// Helper function to send assignment emails
function sendAssignmentEmails(student, module, lecturer, assignmentId) {
  const enrollmentDate = new Date().toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric'
  });

  // Email to Student
  const studentMailOptions = {
    from: `"HAIP Academic Office" <${process.env.EMAIL_USER}>`,
    to: student.email,
    subject: `📚 Module Enrollment Confirmation: ${module.module_code}`,
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
          body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            margin: 0;
            padding: 0;
          }
          .container {
            max-width: 600px;
            margin: 0 auto;
            background: #ffffff;
          }
          .header {
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            padding: 30px 20px;
            text-align: center;
          }
          .header h1 {
            margin: 0;
            font-size: 28px;
            font-weight: 600;
          }
          .header p {
            margin: 10px 0 0;
            opacity: 0.9;
          }
          .content {
            padding: 30px 20px;
            background: #f9f9f9;
          }
          .confirmation-box {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-left: 4px solid #28a745;
          }
          .greeting {
            font-size: 20px;
            color: #4a0a6e;
            margin-bottom: 20px;
            font-weight: 600;
          }
          .success-badge {
            display: inline-block;
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: 600;
            font-size: 14px;
            margin: 15px 0;
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
          }
          .module-details {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
          }
          .module-details h3 {
            color: #4a0a6e;
            margin-top: 0;
            margin-bottom: 15px;
            font-size: 18px;
          }
          .detail-row {
            display: flex;
            margin-bottom: 10px;
            padding: 8px;
            background: white;
            border-radius: 5px;
          }
          .detail-label {
            font-weight: 600;
            width: 140px;
            color: #555;
          }
          .detail-value {
            flex: 1;
            color: #333;
          }
          .lecturer-info {
            background: #e6d4ff;
            padding: 15px;
            border-radius: 5px;
            margin-top: 20px;
          }
          .button {
            display: inline-block;
            padding: 12px 30px;
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            text-decoration: none;
            border-radius: 25px;
            font-weight: 600;
            margin: 20px 0;
          }
          .footer {
            background: #333;
            color: white;
            padding: 20px;
            text-align: center;
            font-size: 14px;
          }
          .footer a {
            color: #ffd700;
            text-decoration: none;
          }
          .next-steps {
            background: #fff3cd;
            border: 1px solid #ffeeba;
            color: #856404;
            padding: 15px;
            border-radius: 5px;
            margin-top: 20px;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>✅ Module Enrollment Confirmed</h1>
            <p>HAIP Student Portal</p>
          </div>
          
          <div class="content">
            <div class="confirmation-box">
              <div class="greeting">
                Dear ${student.full_name},
              </div>
              
              <p>Congratulations! You have been successfully enrolled in the following module:</p>
              
              <div style="text-align: center;">
                <span class="success-badge">
                  ✓ ENROLLMENT CONFIRMED
                </span>
              </div>
              
              <div class="module-details">
                <h3>📋 Module Information</h3>
                
                <div class="detail-row">
                  <span class="detail-label">Module Code:</span>
                  <span class="detail-value"><strong>${module.module_code}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Module Name:</span>
                  <span class="detail-value"><strong>${module.module_name}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Department:</span>
                  <span class="detail-value">${module.department || 'Not specified'}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Credits:</span>
                  <span class="detail-value">${module.credits || 'N/A'}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Enrollment Date:</span>
                  <span class="detail-value">${enrollmentDate}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Status:</span>
                  <span class="detail-value"><span style="color: #28a745; font-weight: 600;">Active</span></span>
                </div>
              </div>
              
              <div class="lecturer-info">
                <h4 style="margin-top: 0; color: #4a0a6e;">👨‍🏫 Your Lecturer</h4>
                <p><strong>Name:</strong> Dr. ${lecturer.full_name}</p>
                <p><strong>Email:</strong> <a href="mailto:${lecturer.email}">${lecturer.email}</a></p>
                <p><strong>Role:</strong> ${module.is_primary ? 'Primary Lecturer' : 'Supporting Lecturer'}</p>
              </div>
              
              <div style="text-align: center;">
                <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/modules" class="button">
                  Access Module Materials
                </a>
              </div>
              
              <div class="next-steps">
                <h4 style="margin-top: 0;">📌 Next Steps:</h4>
                <ol style="margin-bottom: 0;">
                  <li>Log in to the student portal to access module materials</li>
                  <li>Review the module syllabus and learning outcomes</li>
                  <li>Check the module schedule for classes and deadlines</li>
                  <li>Introduce yourself to your lecturer</li>
                  <li>Access recommended readings and resources</li>
                </ol>
              </div>
              
              <p style="margin-top: 20px; color: #666; font-size: 14px;">
                If you have any questions about this module, please contact your lecturer or the academic office.
              </p>
            </div>
          </div>
          
          <div class="footer">
            <p>© ${new Date().getFullYear()} HAIP - Higher Agricultural Institute of Paris</p>
            <p>This is an automated confirmation of your module enrollment</p>
            <p>
              <a href="#">Student Handbook</a> | 
              <a href="#">Academic Calendar</a> | 
              <a href="#">Support</a>
            </p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `
MODULE ENROLLMENT CONFIRMATION - HAIP Student Portal

Dear ${student.full_name},

Congratulations! You have been successfully enrolled in the following module:

MODULE INFORMATION:
------------------
Module Code: ${module.module_code}
Module Name: ${module.module_name}
Department: ${module.department || 'Not specified'}
Credits: ${module.credits || 'N/A'}
Enrollment Date: ${enrollmentDate}
Status: Active

YOUR LECTURER:
-------------
Name: Dr. ${lecturer.full_name}
Email: ${lecturer.email}
Role: ${module.is_primary ? 'Primary Lecturer' : 'Supporting Lecturer'}

NEXT STEPS:
----------
1. Log in to the student portal to access module materials
2. Review the module syllabus and learning outcomes
3. Check the module schedule for classes and deadlines
4. Introduce yourself to your lecturer
5. Access recommended readings and resources

Module Portal Link: ${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/modules

If you have any questions about this module, please contact your lecturer or the academic office.

Best regards,
HAIP Academic Office
Higher Agricultural Institute of Paris
    `
  };

  // Email to Lecturer (confirmation)
  const lecturerMailOptions = {
    from: `"HAIP Academic Office" <${process.env.EMAIL_USER}>`,
    to: lecturer.email,
    subject: `📢 Student Assigned to Module: ${module.module_code}`,
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
          body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            margin: 0;
            padding: 0;
          }
          .container {
            max-width: 600px;
            margin: 0 auto;
            background: #ffffff;
          }
          .header {
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            padding: 30px 20px;
            text-align: center;
          }
          .header h1 {
            margin: 0;
            font-size: 28px;
            font-weight: 600;
          }
          .content {
            padding: 30px 20px;
            background: #f9f9f9;
          }
          .notification-box {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-left: 4px solid #4a0a6e;
          }
          .student-card {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
            border: 1px solid #e0e0e0;
          }
          .student-name {
            font-size: 18px;
            color: #4a0a6e;
            font-weight: 600;
            margin-bottom: 10px;
          }
          .detail-row {
            display: flex;
            margin-bottom: 8px;
          }
          .label {
            font-weight: 600;
            width: 100px;
            color: #555;
          }
          .button {
            display: inline-block;
            padding: 10px 20px;
            background: #4a0a6e;
            color: white;
            text-decoration: none;
            border-radius: 5px;
            margin-top: 15px;
          }
          .footer {
            background: #333;
            color: white;
            padding: 20px;
            text-align: center;
            font-size: 14px;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>📢 New Student Assignment</h1>
          </div>
          <div class="content">
            <div class="notification-box">
              <p>Dear Dr. ${lecturer.full_name},</p>
              
              <p>A new student has been assigned to your module <strong>${module.module_code} - ${module.module_name}</strong>.</p>
              
              <div class="student-card">
                <div class="student-name">${student.full_name}</div>
                <div class="detail-row">
                  <span class="label">Student ID:</span>
                  <span>${student.id}</span>
                </div>
                <div class="detail-row">
                  <span class="label">Email:</span>
                  <span>${student.email}</span>
                </div>
                <div class="detail-row">
                  <span class="label">Enrollment:</span>
                  <span>${enrollmentDate}</span>
                </div>
              </div>
              
              <p><strong>Module Details:</strong></p>
              <ul>
                <li>Module: ${module.module_name} (${module.module_code})</li>
                <li>Department: ${module.department || 'N/A'}</li>
                <li>Credits: ${module.credits || 'N/A'}</li>
                <li>Your Role: ${module.is_primary ? 'Primary Lecturer' : 'Supporting Lecturer'}</li>
              </ul>
              
              <p>You can view the updated student list and module details through your lecturer portal.</p>
              
              <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/lecturer/modules" class="button">
                View Student List
              </a>
              
              <p style="margin-top: 20px; color: #666; font-size: 14px;">
                Total students in this module: [Will be updated]
              </p>
            </div>
          </div>
          <div class="footer">
            <p>HAIP Academic Management System</p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `
NEW STUDENT ASSIGNMENT - Module ${module.module_code}

Dear Dr. ${lecturer.full_name},

A new student has been assigned to your module:

Student Information:
------------------
Name: ${student.full_name}
Student ID: ${student.id}
Email: ${student.email}
Enrollment Date: ${enrollmentDate}

Module Details:
--------------
Module: ${module.module_name} (${module.module_code})
Department: ${module.department || 'N/A'}
Credits: ${module.credits || 'N/A'}
Your Role: ${module.is_primary ? 'Primary Lecturer' : 'Supporting Lecturer'}

You can view the updated student list through your lecturer portal:
${process.env.CORS_ORIGIN || 'http://localhost:5173'}/lecturer/modules/${module.id}/students

Best regards,
HAIP Academic Office
    `
  };

  // Send both emails
  Promise.all([
    transporter.sendMail(studentMailOptions),
    transporter.sendMail(lecturerMailOptions)
  ]).then(([studentInfo, lecturerInfo]) => {
    console.log(`Enrollment emails sent - Student: ${studentInfo.response}, Lecturer: ${lecturerInfo.response}`);

    // Log emails in database
    const logSql = `
      INSERT INTO email_logs (recipient_email, email_type, reference_id, status, sent_at)
      VALUES (?, ?, ?, 'sent', NOW())
    `;

    db.query(logSql, [student.email, student.full_name, 'student_enrollment', assignmentId], (logErr) => {
      if (logErr) console.error("Failed to log student email:", logErr);
    });

    db.query(logSql, [lecturer.email, lecturer.full_name, 'lecturer_notification', assignmentId], (logErr) => {
      if (logErr) console.error("Failed to log lecturer email:", logErr);
    });

  }).catch(error => {
    console.error("Error sending enrollment emails:", error);
  });
}

// Remove student from module
app.delete('/api/lecturer/modules/:moduleId/students/:studentId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.moduleId;
  const studentId = req.params.studentId;

  // Verify lecturer is assigned to this module
  const verifySql = `
    SELECT 1 FROM lecturer_modules 
    WHERE module_id = ? AND lecturer_id = ?
  `;

  db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
    if (err || verifyResults.length === 0) {
      return res.status(403).json({
        success: false,
        message: "You are not assigned to this module"
      });
    }

    // Remove student from module
    const deleteSql = `
      DELETE FROM student_modules 
      WHERE module_id = ? AND student_id = ?
    `;

    db.query(deleteSql, [moduleId, studentId], (err, result) => {
      if (err) {
        console.error("Remove student error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to remove student from module"
        });
      }

      if (result.affectedRows === 0) {
        return res.status(404).json({
          success: false,
          message: "Student not found in this module"
        });
      }

      res.json({
        success: true,
        message: "Student removed from module successfully"
      });
    });
  });
});

// Track module file download
app.post('/api/lecturer/modules/:id/download', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.id;

  // Verify lecturer has access to this module
  const verifySql = `
    SELECT 1 FROM lecturer_modules 
    WHERE module_id = ? AND lecturer_id = ?
  `;

  db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
    if (err || verifyResults.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Access denied"
      });
    }

    res.json({
      success: true,
      message: "Download logged successfully"
    });
  });
});


// Get all marks for a module
app.get('/api/lecturer/modules/:id/marks', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.id;

  // Verify lecturer is assigned to this module
  const verifySql = `
    SELECT 1 FROM lecturer_modules 
    WHERE module_id = ? AND lecturer_id = ?
  `;

  db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
    if (err || verifyResults.length === 0) {
      return res.status(403).json({
        success: false,
        message: "You are not assigned to this module"
      });
    }

    // Get all students and their marks for this module
    const marksSql = `
      SELECT 
        sm.student_id,
        sm.id as student_module_id,
        u.full_name,
        u.email,
        sr.ca_score,
        sr.exam_score,
        sr.total_score,
        sr.grade,
        sr.remarks,
        DATE_FORMAT(sr.recorded_at, '%Y-%m-%d %H:%i:%s') as recorded_at,
        sr.recorded_by
      FROM student_modules sm
      JOIN users u ON sm.student_id = u.id
      LEFT JOIN student_results sr ON sm.id = sr.student_module_id
      WHERE sm.module_id = ?
      ORDER BY u.full_name
    `;

    db.query(marksSql, [moduleId], (err, results) => {
      if (err) {
        console.error("Marks fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        results: results
      });
    });
  });
});

// Get marks for a specific student in a module
app.get('/api/lecturer/modules/:moduleId/students/:studentId/marks', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.moduleId;
  const studentId = req.params.studentId;

  // Verify lecturer is assigned to this module
  const verifySql = `
    SELECT 1 FROM lecturer_modules 
    WHERE module_id = ? AND lecturer_id = ?
  `;

  db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
    if (err || verifyResults.length === 0) {
      return res.status(403).json({
        success: false,
        message: "You are not assigned to this module"
      });
    }

    // Get student module ID
    const studentModuleSql = `
      SELECT id FROM student_modules 
      WHERE module_id = ? AND student_id = ?
    `;

    db.query(studentModuleSql, [moduleId, studentId], (err, studentModuleResults) => {
      if (err || studentModuleResults.length === 0) {
        return res.status(404).json({
          success: false,
          message: "Student not enrolled in this module"
        });
      }

      const studentModuleId = studentModuleResults[0].id;

      // Get marks for this student
      const marksSql = `
        SELECT 
          sr.*,
          DATE_FORMAT(sr.recorded_at, '%Y-%m-%d %H:%i:%s') as recorded_at
        FROM student_results sr
        WHERE sr.student_module_id = ?
      `;

      db.query(marksSql, [studentModuleId], (err, results) => {
        if (err) {
          console.error("Student marks fetch error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        res.json({
          success: true,
          results: results
        });
      });
    });
  });
});

// Add marks for a student
app.post('/api/lecturer/modules/:moduleId/students/:studentId/marks', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.moduleId;
  const studentId = req.params.studentId;
  const { ca_score, exam_score, total_score, grade, remarks } = req.body;

  // Validate input
  if (ca_score === undefined || exam_score === undefined) {
    return res.status(400).json({
      success: false,
      message: "CA score and exam score are required"
    });
  }

  // Get lecturer details for email
  const getLecturerSql = "SELECT full_name, email FROM users WHERE id = ?";

  db.query(getLecturerSql, [lecturerId], (err, lecturerResults) => {
    if (err) {
      console.error("Lecturer fetch error:", err);
    }
    const lecturer = lecturerResults && lecturerResults.length > 0 ? lecturerResults[0] : { full_name: 'Lecturer', email: '' };

    // Get student details for email
    const getStudentSql = "SELECT full_name, email FROM users WHERE id = ?";

    db.query(getStudentSql, [studentId], (err, studentResults) => {
      if (err) {
        console.error("Student fetch error:", err);
      }
      const student = studentResults && studentResults.length > 0 ? studentResults[0] : { full_name: 'Student', email: '' };

      // Verify lecturer is assigned to this module and get module details
      const verifySql = `
        SELECT lm.*, m.module_code, m.module_name, m.credits
        FROM lecturer_modules lm
        JOIN modules m ON lm.module_id = m.id
        WHERE lm.module_id = ? AND lm.lecturer_id = ?
      `;

      db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
        if (err) {
          console.error("Verification error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        if (verifyResults.length === 0) {
          return res.status(403).json({
            success: false,
            message: "You are not assigned to this module"
          });
        }

        const module = verifyResults[0];

        // Get student module ID
        const studentModuleSql = `
          SELECT sm.id, sm.enrollment_date
          FROM student_modules sm
          WHERE sm.module_id = ? AND sm.student_id = ?
        `;

        db.query(studentModuleSql, [moduleId, studentId], (err, studentModuleResults) => {
          if (err) {
            console.error("Student module fetch error:", err);
            return res.status(500).json({
              success: false,
              message: "Database error"
            });
          }

          if (studentModuleResults.length === 0) {
            return res.status(404).json({
              success: false,
              message: "Student not enrolled in this module"
            });
          }

          const studentModuleId = studentModuleResults[0].id;
          const enrollmentDate = studentModuleResults[0].enrollment_date;

          // Check if marks already exist
          const checkMarksSql = `
            SELECT id FROM student_results 
            WHERE student_module_id = ?
          `;

          db.query(checkMarksSql, [studentModuleId], (err, marksResults) => {
            if (err) {
              console.error("Marks check error:", err);
              return res.status(500).json({
                success: false,
                message: "Database error"
              });
            }

            if (marksResults.length > 0) {
              return res.status(400).json({
                success: false,
                message: "Marks already exist for this student. Use update instead."
              });
            }

            // Add marks
            const addMarksSql = `
              INSERT INTO student_results (
                student_module_id, 
                ca_score, 
                exam_score, 
                total_score, 
                grade, 
                remarks, 
                recorded_by, 
                recorded_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
            `;

            db.query(addMarksSql, [
              studentModuleId,
              parseFloat(ca_score),
              parseFloat(exam_score),
              parseFloat(total_score),
              grade,
              remarks,
              lecturerId
            ], (err, result) => {
              if (err) {
                console.error("Add marks error:", err);
                return res.status(500).json({
                  success: false,
                  message: "Failed to add marks"
                });
              }

              // Send email notification to student
              sendMarksEmail(student, module, lecturer, {
                ca_score: parseFloat(ca_score),
                exam_score: parseFloat(exam_score),
                total_score: parseFloat(total_score),
                grade,
                remarks,
                enrollment_date: enrollmentDate,
                result_id: result.insertId
              });

              res.json({
                success: true,
                message: "Marks added successfully",
                result_id: result.insertId,
                emailSent: true
              });
            });
          });
        });
      });
    });
  });
});

// Helper function to send marks email to student
function sendMarksEmail(student, module, lecturer, marksData) {
  const submissionDate = new Date().toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });

  // Determine performance level and message
  let performanceLevel = '';
  let performanceColor = '';
  let performanceMessage = '';

  if (marksData.grade === 'A' || marksData.grade === 'B+') {
    performanceLevel = 'Excellent';
    performanceColor = '#28a745';
    performanceMessage = 'Outstanding performance! Keep up the great work.';
  } else if (marksData.grade === 'B' || marksData.grade === 'B-') {
    performanceLevel = 'Good';
    performanceColor = '#17a2b8';
    performanceMessage = 'Good performance. Continue working hard.';
  } else if (marksData.grade === 'C+' || marksData.grade === 'C') {
    performanceLevel = 'Satisfactory';
    performanceColor = '#ffc107';
    performanceMessage = 'Satisfactory performance. Consider reviewing areas for improvement.';
  } else if (marksData.grade === 'C-' || marksData.grade === 'D+') {
    performanceLevel = 'Passing';
    performanceColor = '#fd7e14';
    performanceMessage = 'You passed. Focus on strengthening your understanding.';
  } else if (marksData.grade === 'D' || marksData.grade === 'E') {
    performanceLevel = 'Below Average';
    performanceColor = '#dc3545';
    performanceMessage = 'Additional effort needed. Please seek academic support.';
  } else {
    performanceLevel = 'Needs Improvement';
    performanceColor = '#721c24';
    performanceMessage = 'Please consult with your lecturer for academic guidance.';
  }

  const mailOptions = {
    from: `"HAIP Academic Records" <${process.env.EMAIL_USER}>`,
    to: student.email,
    subject: `📊 Results Published: ${module.module_code} - ${module.module_name}`,
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
          body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            margin: 0;
            padding: 0;
          }
          .container {
            max-width: 600px;
            margin: 0 auto;
            background: #ffffff;
          }
          .header {
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            padding: 30px 20px;
            text-align: center;
          }
          .header h1 {
            margin: 0;
            font-size: 28px;
            font-weight: 600;
          }
          .header p {
            margin: 10px 0 0;
            opacity: 0.9;
          }
          .content {
            padding: 30px 20px;
            background: #f9f9f9;
          }
          .results-box {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-left: 4px solid ${performanceColor};
          }
          .greeting {
            font-size: 20px;
            color: #4a0a6e;
            margin-bottom: 20px;
            font-weight: 600;
          }
          .performance-badge {
            display: inline-block;
            padding: 8px 20px;
            border-radius: 25px;
            font-weight: 600;
            font-size: 14px;
            margin: 15px 0;
            background: ${performanceColor}20;
            color: ${performanceColor};
            border: 1px solid ${performanceColor}40;
          }
          .scores-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 15px;
            margin: 25px 0;
          }
          .score-card {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 8px;
            text-align: center;
          }
          .score-label {
            font-size: 12px;
            color: #666;
            text-transform: uppercase;
            letter-spacing: 1px;
          }
          .score-value {
            font-size: 32px;
            font-weight: 700;
            color: #4a0a6e;
            margin: 5px 0;
          }
          .score-max {
            font-size: 12px;
            color: #999;
          }
          .grade-circle {
            width: 100px;
            height: 100px;
            border-radius: 50%;
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 20px auto;
          }
          .grade-text {
            font-size: 40px;
            font-weight: 800;
            color: white;
          }
          .module-details {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
          }
          .detail-row {
            display: flex;
            margin-bottom: 10px;
            padding: 8px;
            background: white;
            border-radius: 5px;
          }
          .detail-label {
            font-weight: 600;
            width: 140px;
            color: #555;
          }
          .detail-value {
            flex: 1;
            color: #333;
          }
          .remarks-box {
            background: #fff3cd;
            border: 1px solid #ffeeba;
            color: #856404;
            padding: 15px;
            border-radius: 5px;
            margin: 20px 0;
          }
          .button {
            display: inline-block;
            padding: 12px 30px;
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            text-decoration: none;
            border-radius: 25px;
            font-weight: 600;
            margin: 20px 0;
          }
          .footer {
            background: #333;
            color: white;
            padding: 20px;
            text-align: center;
            font-size: 14px;
          }
          .footer a {
            color: #ffd700;
            text-decoration: none;
          }
          .info-note {
            background: #e6d4ff;
            padding: 15px;
            border-radius: 5px;
            margin-top: 20px;
            font-size: 14px;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>📊 Your Results Are Ready</h1>
            <p>Module Results Published</p>
          </div>
          
          <div class="content">
            <div class="results-box">
              <div class="greeting">
                Dear ${student.full_name},
              </div>
              
              <p>Your results for the following module have been published:</p>
              
              <div style="text-align: center;">
                <span class="performance-badge">
                  ${performanceLevel} PERFORMANCE
                </span>
              </div>
              
              <div class="grade-circle">
                <span class="grade-text">${marksData.grade}</span>
              </div>
              
              <div class="scores-grid">
                <div class="score-card">
                  <div class="score-label">CA Score</div>
                  <div class="score-value">${marksData.ca_score}</div>
                  <div class="score-max">/ 50</div>
                </div>
                <div class="score-card">
                  <div class="score-label">Exam Score</div>
                  <div class="score-value">${marksData.exam_score}</div>
                  <div class="score-max">/ 50</div>
                </div>
                <div class="score-card">
                  <div class="score-label">Total</div>
                  <div class="score-value">${marksData.total_score}</div>
                  <div class="score-max">/ 100</div>
                </div>
              </div>
              
              <div class="module-details">
                <h3 style="margin-top: 0; color: #4a0a6e;">📋 Module Information</h3>
                
                <div class="detail-row">
                  <span class="detail-label">Module Code:</span>
                  <span class="detail-value"><strong>${module.module_code}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Module Name:</span>
                  <span class="detail-value"><strong>${module.module_name}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Lecturer:</span>
                  <span class="detail-value">Dr. ${lecturer.full_name}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Enrollment Date:</span>
                  <span class="detail-value">${new Date(marksData.enrollment_date).toLocaleDateString()}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Results Published:</span>
                  <span class="detail-value">${submissionDate}</span>
                </div>
              </div>
              
              ${marksData.remarks ? `
                <div class="remarks-box">
                  <h4 style="margin-top: 0;">📝 Lecturer's Remarks:</h4>
                  <p style="margin-bottom: 0;">${marksData.remarks}</p>
                </div>
              ` : ''}
              
              <div style="background: ${performanceColor}10; padding: 20px; border-radius: 5px; margin: 20px 0;">
                <h4 style="margin-top: 0; color: ${performanceColor};">${performanceMessage}</h4>
                ${marksData.grade === 'A' || marksData.grade === 'B+' ?
        '<p>Your dedication and hard work have paid off. Continue maintaining this excellent standard.</p>' :
        marksData.grade === 'B' || marksData.grade === 'B-' ?
          '<p>Good job! With a bit more effort, you can achieve even better results.</p>' :
          marksData.grade === 'C+' || marksData.grade === 'C' ?
            '<p>You\'ve met the requirements. Consider seeking clarification on topics you found challenging.</p>' :
            '<p>Don\'t be discouraged. Use this as motivation to improve. Your lecturer is available to help.</p>'
      }
              </div>
              
              <div style="text-align: center;">
                <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/marks" class="button">
                  View Full Results
                </a>
              </div>
              
              <div class="info-note">
                <p style="margin: 0;"><strong>📌 Important Notes:</strong></p>
                <ul style="margin: 10px 0 0 0; padding-left: 20px;">
                  <li>These results are provisional and subject to academic board approval</li>
                  <li>If you have concerns about your results, contact your lecturer within 7 days</li>
                  <li>Official transcripts will be available after final approval</li>
                </ul>
              </div>
            </div>
          </div>
          
          <div class="footer">
            <p>© ${new Date().getFullYear()} HAIP - Higher Agricultural Institute of Paris</p>
            <p>This is an automated message from the Academic Records System</p>
            <p>
              <a href="#">Academic Calendar</a> | 
              <a href="#">Results Policy</a> | 
              <a href="#">Student Support</a>
            </p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `
YOUR RESULTS HAVE BEEN PUBLISHED - HAIP Student Portal

Dear ${student.full_name},

Your results for the following module have been published:

MODULE INFORMATION:
------------------
Module Code: ${module.module_code}
Module Name: ${module.module_name}
Lecturer: Dr. ${lecturer.full_name}
Enrollment Date: ${new Date(marksData.enrollment_date).toLocaleDateString()}
Results Published: ${submissionDate}

YOUR RESULTS:
------------
CA Score: ${marksData.ca_score} / 50
Exam Score: ${marksData.exam_score} / 50
Total Score: ${marksData.total_score} / 100
Grade: ${marksData.grade}
Performance: ${performanceLevel}

${marksData.remarks ? `LECTURER'S REMARKS:\n${marksData.remarks}\n` : ''}

${performanceMessage}

IMPORTANT NOTES:
---------------
1. These results are provisional and subject to academic board approval
2. If you have concerns about your results, contact your lecturer within 7 days
3. Official transcripts will be available after final approval

View your detailed results online:
${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/marks

Best regards,
HAIP Academic Records
Higher Agricultural Institute of Paris
    `
  };

  // Send the email
  transporter.sendMail(mailOptions, (error, info) => {
    if (error) {
      console.error("Error sending results email to student:", error);
    } else {
      console.log(`Results email sent to student ${student.email}: ${info.response}`);

      // Log email in database
      const logSql = `
        INSERT INTO email_logs (recipient_email, email_type, reference_id, status, sent_at)
        VALUES (?, 'student_results', ?, 'sent', NOW())
      `;
      db.query(logSql, [student.email, student.full_name, marksData.result_id], (logErr) => {
        if (logErr) {
          console.error("Failed to log email:", logErr);
        }
      });
    }
  });
}

// Update marks for a student
app.put('/api/lecturer/modules/:moduleId/students/:studentId/marks/:resultId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const moduleId = req.params.moduleId;
  const studentId = req.params.studentId;
  const resultId = req.params.resultId;
  const { ca_score, exam_score, total_score, grade, remarks } = req.body;

  // Validate input
  if (ca_score === undefined || exam_score === undefined) {
    return res.status(400).json({
      success: false,
      message: "CA score and exam score are required"
    });
  }

  // Get lecturer details for email
  const getLecturerSql = "SELECT full_name, email FROM users WHERE id = ?";

  db.query(getLecturerSql, [lecturerId], (err, lecturerResults) => {
    if (err) {
      console.error("Lecturer fetch error:", err);
    }
    const lecturer = lecturerResults && lecturerResults.length > 0 ? lecturerResults[0] : { full_name: 'Lecturer', email: '' };

    // Get student details for email
    const getStudentSql = "SELECT full_name, email FROM users WHERE id = ?";

    db.query(getStudentSql, [studentId], (err, studentResults) => {
      if (err) {
        console.error("Student fetch error:", err);
      }
      const student = studentResults && studentResults.length > 0 ? studentResults[0] : { full_name: 'Student', email: '' };

      // Verify lecturer is assigned to this module and get module details
      const verifySql = `
        SELECT lm.*, m.module_code, m.module_name, m.credits
        FROM lecturer_modules lm
        JOIN modules m ON lm.module_id = m.id
        WHERE lm.module_id = ? AND lm.lecturer_id = ?
      `;

      db.query(verifySql, [moduleId, lecturerId], (err, verifyResults) => {
        if (err) {
          console.error("Verification error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        if (verifyResults.length === 0) {
          return res.status(403).json({
            success: false,
            message: "You are not assigned to this module"
          });
        }

        const module = verifyResults[0];

        // Get student module ID and enrollment details
        const studentModuleSql = `
          SELECT sm.id, sm.enrollment_date
          FROM student_modules sm
          WHERE sm.module_id = ? AND sm.student_id = ?
        `;

        db.query(studentModuleSql, [moduleId, studentId], (err, studentModuleResults) => {
          if (err) {
            console.error("Student module fetch error:", err);
            return res.status(500).json({
              success: false,
              message: "Database error"
            });
          }

          if (studentModuleResults.length === 0) {
            return res.status(404).json({
              success: false,
              message: "Student not enrolled in this module"
            });
          }

          const studentModuleId = studentModuleResults[0].id;
          const enrollmentDate = studentModuleResults[0].enrollment_date;

          // Get existing marks for comparison
          const getExistingMarksSql = `
            SELECT ca_score, exam_score, total_score, grade, remarks, recorded_at
            FROM student_results 
            WHERE id = ? AND student_module_id = ?
          `;

          db.query(getExistingMarksSql, [resultId, studentModuleId], (err, existingResults) => {
            if (err) {
              console.error("Fetch existing marks error:", err);
              return res.status(500).json({
                success: false,
                message: "Database error"
              });
            }

            if (existingResults.length === 0) {
              return res.status(404).json({
                success: false,
                message: "Marks record not found for this student"
              });
            }

            const existingMarks = existingResults[0];

            // Update marks
            const updateMarksSql = `
              UPDATE student_results 
              SET 
                ca_score = ?,
                exam_score = ?,
                total_score = ?,
                grade = ?,
                remarks = ?,
                recorded_by = ?,
                recorded_at = NOW()
              WHERE id = ?
            `;

            db.query(updateMarksSql, [
              parseFloat(ca_score),
              parseFloat(exam_score),
              parseFloat(total_score),
              grade,
              remarks,
              lecturerId,
              resultId
            ], (err, result) => {
              if (err) {
                console.error("Update marks error:", err);
                return res.status(500).json({
                  success: false,
                  message: "Failed to update marks"
                });
              }

              // Calculate changes for email
              const changes = {
                ca: {
                  old: existingMarks.ca_score,
                  new: parseFloat(ca_score),
                  changed: existingMarks.ca_score !== parseFloat(ca_score)
                },
                exam: {
                  old: existingMarks.exam_score,
                  new: parseFloat(exam_score),
                  changed: existingMarks.exam_score !== parseFloat(exam_score)
                },
                total: {
                  old: existingMarks.total_score,
                  new: parseFloat(total_score),
                  changed: existingMarks.total_score !== parseFloat(total_score)
                },
                grade: {
                  old: existingMarks.grade,
                  new: grade,
                  changed: existingMarks.grade !== grade
                }
              };

              // Send email notification to student about updated marks
              sendMarksUpdateEmail(student, module, lecturer, {
                ...changes,
                remarks: {
                  old: existingMarks.remarks,
                  new: remarks,
                  changed: existingMarks.remarks !== remarks
                },
                enrollment_date: enrollmentDate,
                result_id: resultId,
                previous_recorded: existingMarks.recorded_at,
                current_recorded: new Date()
              });

              res.json({
                success: true,
                message: "Marks updated successfully",
                emailSent: true,
                changes: changes
              });
            });
          });
        });
      });
    });
  });
});

// Helper function to send marks update email to student
function sendMarksUpdateEmail(student, module, lecturer, updateData) {
  const updateDate = new Date().toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });

  const previousDate = new Date(updateData.previous_recorded).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });

  // Determine if marks improved or declined
  const scoreChange = updateData.total.new - updateData.total.old;
  const improved = scoreChange > 0;
  const unchanged = scoreChange === 0;

  // Performance level based on new grade
  let performanceLevel = '';
  let performanceColor = '';

  if (updateData.grade.new === 'A' || updateData.grade.new === 'B+') {
    performanceLevel = 'Excellent';
    performanceColor = '#28a745';
  } else if (updateData.grade.new === 'B' || updateData.grade.new === 'B-') {
    performanceLevel = 'Good';
    performanceColor = '#17a2b8';
  } else if (updateData.grade.new === 'C+' || updateData.grade.new === 'C') {
    performanceLevel = 'Satisfactory';
    performanceColor = '#ffc107';
  } else if (updateData.grade.new === 'C-' || updateData.grade.new === 'D+') {
    performanceLevel = 'Passing';
    performanceColor = '#fd7e14';
  } else {
    performanceLevel = 'Needs Improvement';
    performanceColor = '#dc3545';
  }

  const mailOptions = {
    from: `"HAIP Academic Records" <${process.env.EMAIL_USER}>`,
    to: student.email,
    subject: `📝 Results Updated: ${module.module_code} - ${module.module_name}`,
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
          body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            margin: 0;
            padding: 0;
          }
          .container {
            max-width: 600px;
            margin: 0 auto;
            background: #ffffff;
          }
          .header {
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            padding: 30px 20px;
            text-align: center;
          }
          .header h1 {
            margin: 0;
            font-size: 28px;
            font-weight: 600;
          }
          .header p {
            margin: 10px 0 0;
            opacity: 0.9;
          }
          .content {
            padding: 30px 20px;
            background: #f9f9f9;
          }
          .update-box {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-left: 4px solid ${improved ? '#28a745' : unchanged ? '#ffc107' : '#dc3545'};
          }
          .greeting {
            font-size: 20px;
            color: #4a0a6e;
            margin-bottom: 20px;
            font-weight: 600;
          }
          .update-badge {
            display: inline-block;
            padding: 8px 20px;
            border-radius: 25px;
            font-weight: 600;
            font-size: 14px;
            margin: 15px 0;
            background: ${improved ? '#d4edda' : unchanged ? '#fff3cd' : '#f8d7da'};
            color: ${improved ? '#155724' : unchanged ? '#856404' : '#721c24'};
            border: 1px solid ${improved ? '#c3e6cb' : unchanged ? '#ffeeba' : '#f5c6cb'};
          }
          .comparison-table {
            width: 100%;
            border-collapse: collapse;
            margin: 25px 0;
            background: #f8f9fa;
            border-radius: 8px;
            overflow: hidden;
          }
          .comparison-table th {
            background: #4a0a6e;
            color: white;
            padding: 12px;
            text-align: center;
          }
          .comparison-table td {
            padding: 12px;
            text-align: center;
            border-bottom: 1px solid #dee2e6;
          }
          .comparison-table tr:last-child td {
            border-bottom: none;
          }
          .old-value {
            color: #dc3545;
            text-decoration: line-through;
          }
          .new-value {
            color: #28a745;
            font-weight: 700;
          }
          .unchanged-value {
            color: #6c757d;
          }
          .change-indicator {
            font-size: 14px;
            margin-left: 5px;
          }
          .score-cell {
            font-size: 18px;
            font-weight: 600;
          }
          .module-details {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
          }
          .detail-row {
            display: flex;
            margin-bottom: 10px;
            padding: 8px;
            background: white;
            border-radius: 5px;
          }
          .detail-label {
            font-weight: 600;
            width: 140px;
            color: #555;
          }
          .detail-value {
            flex: 1;
            color: #333;
          }
          .remarks-box {
            background: #fff3cd;
            border: 1px solid #ffeeba;
            color: #856404;
            padding: 15px;
            border-radius: 5px;
            margin: 20px 0;
          }
          .button {
            display: inline-block;
            padding: 12px 30px;
            background: linear-gradient(135deg, #4a0a6e, #6b2a8e);
            color: white;
            text-decoration: none;
            border-radius: 25px;
            font-weight: 600;
            margin: 20px 0;
          }
          .footer {
            background: #333;
            color: white;
            padding: 20px;
            text-align: center;
            font-size: 14px;
          }
          .footer a {
            color: #ffd700;
            text-decoration: none;
          }
          .timestamp-info {
            background: #e6d4ff;
            padding: 15px;
            border-radius: 5px;
            margin-top: 20px;
            font-size: 14px;
          }
          .performance-indicator {
            padding: 15px;
            border-radius: 5px;
            margin: 20px 0;
            background: ${performanceColor}10;
            color: ${performanceColor};
            text-align: center;
            font-weight: 600;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>📝 Results Updated</h1>
            <p>Your marks have been revised</p>
          </div>
          
          <div class="content">
            <div class="update-box">
              <div class="greeting">
                Dear ${student.full_name},
              </div>
              
              <p>Your results for <strong>${module.module_code} - ${module.module_name}</strong> have been updated by your lecturer.</p>
              
              <div style="text-align: center;">
                <span class="update-badge">
                  ${improved ? '📈 MARKS IMPROVED' : unchanged ? '📊 MARKS UPDATED (NO CHANGE)' : '📉 MARKS ADJUSTED'}
                </span>
              </div>
              
              <div class="performance-indicator">
                Current Performance: ${performanceLevel}
              </div>
              
              <h3 style="color: #4a0a6e; margin: 20px 0 10px;">Score Comparison</h3>
              
              <table class="comparison-table">
                <thead>
                  <tr>
                    <th>Component</th>
                    <th>Previous</th>
                    <th>Current</th>
                    <th>Change</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td><strong>CA Score</strong></td>
                    <td class="score-cell ${updateData.ca.changed ? 'old-value' : ''}">
                      ${updateData.ca.old} / 40
                    </td>
                    <td class="score-cell ${updateData.ca.changed ? 'new-value' : 'unchanged-value'}">
                      ${updateData.ca.new} / 40
                    </td>
                    <td>
                      ${updateData.ca.changed ?
        `<span style="color: ${updateData.ca.new > updateData.ca.old ? '#28a745' : '#dc3545'}">
                          ${updateData.ca.new > updateData.ca.old ? '↑' : '↓'} 
                          ${Math.abs(updateData.ca.new - updateData.ca.old).toFixed(1)}
                        </span>` :
        '<span style="color: #6c757d;">—</span>'
      }
                    </td>
                  </tr>
                  <tr>
                    <td><strong>Exam Score</strong></td>
                    <td class="score-cell ${updateData.exam.changed ? 'old-value' : ''}">
                      ${updateData.exam.old} / 60
                    </td>
                    <td class="score-cell ${updateData.exam.changed ? 'new-value' : 'unchanged-value'}">
                      ${updateData.exam.new} / 60
                    </td>
                    <td>
                      ${updateData.exam.changed ?
        `<span style="color: ${updateData.exam.new > updateData.exam.old ? '#28a745' : '#dc3545'}">
                          ${updateData.exam.new > updateData.exam.old ? '↑' : '↓'} 
                          ${Math.abs(updateData.exam.new - updateData.exam.old).toFixed(1)}
                        </span>` :
        '<span style="color: #6c757d;">—</span>'
      }
                    </td>
                  </tr>
                  <tr>
                    <td><strong>Total Score</strong></td>
                    <td class="score-cell ${updateData.total.changed ? 'old-value' : ''}">
                      ${updateData.total.old} / 100
                    </td>
                    <td class="score-cell ${updateData.total.changed ? 'new-value' : 'unchanged-value'}">
                      ${updateData.total.new} / 100
                    </td>
                    <td>
                      ${updateData.total.changed ?
        `<span style="color: ${updateData.total.new > updateData.total.old ? '#28a745' : '#dc3545'}; font-weight: 700;">
                          ${updateData.total.new > updateData.total.old ? '↑' : '↓'} 
                          ${Math.abs(updateData.total.new - updateData.total.old).toFixed(1)}
                        </span>` :
        '<span style="color: #6c757d;">No change</span>'
      }
                    </td>
                  </tr>
                  <tr>
                    <td><strong>Grade</strong></td>
                    <td class="score-cell ${updateData.grade.changed ? 'old-value' : ''}">
                      ${updateData.grade.old}
                    </td>
                    <td class="score-cell ${updateData.grade.changed ? 'new-value' : 'unchanged-value'}">
                      ${updateData.grade.new}
                    </td>
                    <td>
                      ${updateData.grade.changed ?
        `<span style="color: #ffc107;">↻ Updated</span>` :
        '<span style="color: #6c757d;">—</span>'
      }
                    </td>
                  </tr>
                </tbody>
              </table>
              
              <div class="module-details">
                <h3 style="margin-top: 0; color: #4a0a6e;">📋 Module Information</h3>
                
                <div class="detail-row">
                  <span class="detail-label">Module Code:</span>
                  <span class="detail-value"><strong>${module.module_code}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Module Name:</span>
                  <span class="detail-value"><strong>${module.module_name}</strong></span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Lecturer:</span>
                  <span class="detail-value">Dr. ${lecturer.full_name}</span>
                </div>
                
                <div class="detail-row">
                  <span class="detail-label">Enrollment Date:</span>
                  <span class="detail-value">${new Date(updateData.enrollment_date).toLocaleDateString()}</span>
                </div>
              </div>
              
              ${updateData.remarks.changed ? `
                <div class="remarks-box">
                  <h4 style="margin-top: 0;">📝 Updated Remarks:</h4>
                  <p><span style="color: #dc3545; text-decoration: line-through;">${updateData.remarks.old || 'No previous remarks'}</span></p>
                  <p><strong style="color: #28a745;">New: </strong>${updateData.remarks.new || 'No remarks added'}</p>
                </div>
              ` : updateData.remarks.new ? `
                <div class="remarks-box">
                  <h4 style="margin-top: 0;">📝 Lecturer's Remarks:</h4>
                  <p>${updateData.remarks.new}</p>
                </div>
              ` : ''}
              
              <div style="text-align: center;">
                <a href="${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/results" class="button">
                  View Updated Results
                </a>
              </div>
              
              <div class="timestamp-info">
                <p style="margin: 0;"><strong>⏱️ Timeline:</strong></p>
                <ul style="margin: 10px 0 0 0;">
                  <li>Originally recorded: ${previousDate}</li>
                  <li>Last updated: ${updateDate}</li>
                </ul>
              </div>
              
              <p style="margin-top: 20px; color: #666; font-size: 14px;">
                <strong>Note:</strong> If you have questions about these updated marks, please contact your lecturer within 7 days.
              </p>
            </div>
          </div>
          
          <div class="footer">
            <p>© ${new Date().getFullYear()} HAIP - Higher Agricultural Institute of Paris</p>
            <p>This is an automated notification of results update</p>
            <p>
              <a href="#">Academic Calendar</a> | 
              <a href="#">Results Policy</a> | 
              <a href="#">Student Support</a>
            </p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `
RESULTS UPDATE NOTIFICATION - HAIP Student Portal

Dear ${student.full_name},

Your results for ${module.module_code} - ${module.module_name} have been updated by your lecturer.

UPDATE SUMMARY:
---------------
${improved ? '✓ Your marks have improved' : unchanged ? '• Marks were updated (no change in total)' : '• Your marks have been adjusted'}

SCORE COMPARISON:
----------------
Component        Previous    Current     Change
CA Score:        ${updateData.ca.old}/40    ${updateData.ca.new}/40    ${updateData.ca.changed ? (updateData.ca.new > updateData.ca.old ? '+' : '') + (updateData.ca.new - updateData.ca.old).toFixed(1) : 'No change'}
Exam Score:      ${updateData.exam.old}/60   ${updateData.exam.new}/60   ${updateData.exam.changed ? (updateData.exam.new > updateData.exam.old ? '+' : '') + (updateData.exam.new - updateData.exam.old).toFixed(1) : 'No change'}
Total Score:     ${updateData.total.old}/100  ${updateData.total.new}/100  ${updateData.total.changed ? (updateData.total.new > updateData.total.old ? '+' : '') + (updateData.total.new - updateData.total.old).toFixed(1) : 'No change'}
Grade:           ${updateData.grade.old}       ${updateData.grade.new}       ${updateData.grade.changed ? 'Updated' : 'No change'}

MODULE INFORMATION:
------------------
Module: ${module.module_name} (${module.module_code})
Lecturer: Dr. ${lecturer.full_name}
Enrollment Date: ${new Date(updateData.enrollment_date).toLocaleDateString()}

${updateData.remarks.changed ? `
REMARKS UPDATE:
--------------
Previous: ${updateData.remarks.old || 'No previous remarks'}
Current:  ${updateData.remarks.new || 'No remarks added'}
` : updateData.remarks.new ? `
LECTURER'S REMARKS:
------------------
${updateData.remarks.new}
` : ''}

TIMELINE:
--------
Originally recorded: ${previousDate}
Last updated: ${updateDate}

View your updated results online:
${process.env.CORS_ORIGIN || 'http://localhost:5173'}/student/results/

Note: If you have questions about these updated marks, please contact your lecturer within 7 days.

Best regards,
HAIP Academic Records
Higher Agricultural Institute of Paris
    `
  };

  // Send the email
  transporter.sendMail(mailOptions, (error, info) => {
    if (error) {
      console.error("Error sending marks update email to student:", error);
    } else {
      console.log(`Marks update email sent to student ${student.email}: ${info.response}`);

      // Log email in database
      const logSql = `
        INSERT INTO email_logs (recipient_email, email_type, reference_id, status, sent_at)
        VALUES (?, 'student_results_update', ?, 'sent', NOW())
      `;
      db.query(logSql, [student.email, student.full_name, updateData.result_id], (logErr) => {
        if (logErr) {
          console.error("Failed to log email:", logErr);
        }
      });
    }
  });
}
// ----------- LECTURER PROFILE BACKEND API -----------

// GET lecturer profile (for lecturer themselves)
app.get('/api/lecturer/profile', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      u.*,
      f.full_name as faculty_name,
      f.department as faculty_department,
      f.position as faculty_position,
      f.email as faculty_email,
      f.phone as faculty_phone,
      f.qualification as faculty_qualification,
      DATE_FORMAT(u.created_at, '%Y-%m-%d %H:%i:%s') as created_at_formatted,
      DATE_FORMAT(u.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at_formatted,
      DATE_FORMAT(u.last_login, '%Y-%m-%d %H:%i:%s') as last_login_formatted,
      (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1) as assigned_modules_count,
      (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1 AND is_primary = 1) as primary_modules_count
    FROM users u
    LEFT JOIN faculty f ON u.faculty_id = f.id
    WHERE u.id = ?
  `;

  db.query(sql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Lecturer profile fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Lecturer profile not found"
      });
    }

    // Remove password from response
    const lecturerData = { ...results[0] };
    delete lecturerData.password;

    res.json(lecturerData);
  });
});

// PUT update lecturer profile (basic info)
app.put('/api/lecturer/profile', upload.single('profile_image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const {
    full_name,
    email,
    bio
  } = req.body;

  // Validation
  if (!full_name || !email) {
    // if (req.file) fs.unlinkSync(req.file.path);
    return res.status(400).json({
      success: false,
      message: "Full name and email are required"
    });
  }

  // Check if email already exists (excluding current lecturer)
  const checkEmailSql = 'SELECT id FROM users WHERE email = ? AND id != ?';
  db.query(checkEmailSql, [email, req.session.user.id], (err, results) => {
    if (err) {
      console.error("Email check error:", err);
      // if (req.file) fs.unlinkSync(req.file.path);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0) {
      // if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({
        success: false,
        message: "Email already exists"
      });
    }

    // Get current lecturer data
    const getCurrentSql = 'SELECT profile_image FROM users WHERE id = ?';
    db.query(getCurrentSql, [req.session.user.id], (err, currentResults) => {
      if (err) {
        console.error("Get current lecturer error:", err);
        // if (req.file) fs.unlinkSync(req.file.path);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      const currentLecturer = currentResults[0];
      let oldProfileImage = currentLecturer.profile_image;

      // Prepare update data
      const updateData = {
        full_name: full_name.trim(),
        email: email.trim(),
        bio: bio ? bio.trim() : null,
        updated_at: new Date()
      };

      // Handle profile image update
      if (req.file) {
        // Delete old profile image if exists
        if (oldProfileImage) {
          const oldFilePath = path.join(__dirname, 'uploads', oldProfileImage);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old profile image:", fileErr);
          //   }
          // }
        }
        updateData.profile_image = req.file.filename;
      } else if (req.body.remove_profile_image === 'true') {
        // Remove profile image if requested
        if (oldProfileImage) {
          const oldFilePath = path.join(__dirname, 'uploads', oldProfileImage);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old profile image:", fileErr);
          //   }
          // }
        }
        updateData.profile_image = null;
      }

      // Update lecturer profile
      const updateSql = 'UPDATE users SET ? WHERE id = ?';

      db.query(updateSql, [updateData, req.session.user.id], (err, result) => {
        if (err) {
          console.error("Update lecturer profile error:", err);

          // Clean up uploaded file if there's an error
          // if (req.file) {
          //   fs.unlinkSync(req.file.path);
          // }

          return res.status(500).json({
            success: false,
            message: "Failed to update profile"
          });
        }

        // Get the updated lecturer data
        const getLecturerSql = `
          SELECT 
            u.*,
            f.full_name as faculty_name,
            f.department as faculty_department,
            f.position as faculty_position,
            DATE_FORMAT(u.created_at, '%Y-%m-%d %H:%i:%s') as created_at_formatted,
            DATE_FORMAT(u.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at_formatted,
            DATE_FORMAT(u.last_login, '%Y-%m-%d %H:%i:%s') as last_login_formatted,
            (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1) as assigned_modules_count,
            (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1 AND is_primary = 1) as primary_modules_count
          FROM users u
          LEFT JOIN faculty f ON u.faculty_id = f.id
          WHERE u.id = ?
        `;

        db.query(getLecturerSql, [req.session.user.id], (err, lecturerResults) => {
          if (err) {
            console.error("Get updated lecturer error:", err);
            return res.json({
              success: true,
              message: "Profile updated successfully but failed to retrieve updated data"
            });
          }

          const lecturerData = { ...lecturerResults[0] };
          delete lecturerData.password;

          // Update session data
          req.session.user.full_name = lecturerData.full_name;
          req.session.user.email = lecturerData.email;
          req.session.user.profile_image = lecturerData.profile_image;

          res.json({
            success: true,
            message: "Profile updated successfully",
            lecturer: lecturerData
          });
        });
      });
    });
  });
});

// PUT change password for lecturer
app.put('/api/lecturer/profile/change-password', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { current_password, new_password, confirm_password } = req.body;

  // Validation
  if (!current_password || !new_password || !confirm_password) {
    return res.status(400).json({
      success: false,
      message: "All password fields are required"
    });
  }

  if (new_password !== confirm_password) {
    return res.status(400).json({
      success: false,
      message: "New passwords do not match"
    });
  }

  if (new_password.length < 6) {
    return res.status(400).json({
      success: false,
      message: "New password must be at least 6 characters long"
    });
  }

  // Get current password
  const getPasswordSql = 'SELECT password FROM users WHERE id = ?';
  db.query(getPasswordSql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Get password error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Lecturer not found"
      });
    }

    // Verify current password
    const currentHashedPassword = results[0].password;
    // Note: Use bcrypt.compare() here if you're using bcrypt
    if (current_password !== currentHashedPassword) {
      return res.status(400).json({
        success: false,
        message: "Current password is incorrect"
      });
    }

    // Hash new password
    const hashedNewPassword = new_password; // Simple for demo, use bcrypt in production

    // Update password
    const updateSql = 'UPDATE users SET password = ?, updated_at = NOW() WHERE id = ?';

    db.query(updateSql, [hashedNewPassword, req.session.user.id], (err, result) => {
      if (err) {
        console.error("Change password error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to change password"
        });
      }

      res.json({
        success: true,
        message: "Password changed successfully"
      });
    });
  });
});

// GET lecturer's assigned modules
app.get('/api/lecturer/assigned-modules', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      lm.*,
      m.module_code,
      m.module_name,
      m.credits,
      m.semester,
      m.year_level,
      m.status as module_status,
      DATE_FORMAT(lm.assigned_at, '%Y-%m-%d %H:%i:%s') as assigned_at_formatted
    FROM lecturer_modules lm
    JOIN modules m ON lm.module_id = m.id
    WHERE lm.lecturer_id = ? AND lm.is_active = 1
    ORDER BY lm.is_primary DESC, m.module_code
  `;

  db.query(sql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Lecturer modules fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});



// ----------- ACCOUNTANT PROFILE BACKEND API -----------

// GET lecturer profile (for lecturer themselves)
app.get('/api/acc/profile', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      u.*,
      f.full_name as faculty_name,
      f.department as faculty_department,
      f.position as faculty_position,
      f.email as faculty_email,
      f.phone as faculty_phone,
      f.qualification as faculty_qualification,
      DATE_FORMAT(u.created_at, '%Y-%m-%d %H:%i:%s') as created_at_formatted,
      DATE_FORMAT(u.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at_formatted,
      DATE_FORMAT(u.last_login, '%Y-%m-%d %H:%i:%s') as last_login_formatted,
      (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1) as assigned_modules_count,
      (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1 AND is_primary = 1) as primary_modules_count
    FROM users u
    LEFT JOIN faculty f ON u.faculty_id = f.id
    WHERE u.id = ?
  `;

  db.query(sql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Lecturer profile fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Lecturer profile not found"
      });
    }

    // Remove password from response
    const lecturerData = { ...results[0] };
    delete lecturerData.password;

    res.json(lecturerData);
  });
});

// PUT update lecturer profile (basic info)
app.put('/api/acc/profile', upload.single('profile_image'), (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const {
    full_name,
    email,
    bio
  } = req.body;

  // Validation
  if (!full_name || !email) {
    // if (req.file) fs.unlinkSync(req.file.path);
    return res.status(400).json({
      success: false,
      message: "Full name and email are required"
    });
  }

  // Check if email already exists (excluding current lecturer)
  const checkEmailSql = 'SELECT id FROM users WHERE email = ? AND id != ?';
  db.query(checkEmailSql, [email, req.session.user.id], (err, results) => {
    if (err) {
      console.error("Email check error:", err);
      // if (req.file) fs.unlinkSync(req.file.path);
      // return res.status(500).json({
      //   success: false,
      //   message: "Database error"
      // });
    }

    if (results.length > 0) {
      // if (req.file) fs.unlinkSync(req.file.path);
      // return res.status(400).json({
      //   success: false,
      //   message: "Email already exists"
      // });
    }

    // Get current lecturer data
    const getCurrentSql = 'SELECT profile_image FROM users WHERE id = ?';
    db.query(getCurrentSql, [req.session.user.id], (err, currentResults) => {
      if (err) {
        console.error("Get current lecturer error:", err);
        // if (req.file) fs.unlinkSync(req.file.path);
        // return res.status(500).json({
        //   success: false,
        //   message: "Database error"
        // });
      }

      const currentLecturer = currentResults[0];
      let oldProfileImage = currentLecturer.profile_image;

      // Prepare update data
      const updateData = {
        full_name: full_name.trim(),
        email: email.trim(),
        bio: bio ? bio.trim() : null,
        updated_at: new Date()
      };

      // Handle profile image update
      if (req.file) {
        // Delete old profile image if exists
        if (oldProfileImage) {
          const oldFilePath = path.join(__dirname, 'uploads', oldProfileImage);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old profile image:", fileErr);
          //   }
          // }
        }
        updateData.profile_image = req.file.filename;
      } else if (req.body.remove_profile_image === 'true') {
        // Remove profile image if requested
        if (oldProfileImage) {
          const oldFilePath = path.join(__dirname, 'uploads', oldProfileImage);
          // if (fs.existsSync(oldFilePath)) {
          //   try {
          //     fs.unlinkSync(oldFilePath);
          //   } catch (fileErr) {
          //     console.error("Error deleting old profile image:", fileErr);
          //   }
          // }
        }
        updateData.profile_image = null;
      }

      // Update lecturer profile
      const updateSql = 'UPDATE users SET ? WHERE id = ?';

      db.query(updateSql, [updateData, req.session.user.id], (err, result) => {
        if (err) {
          console.error("Update lecturer profile error:", err);

          // Clean up uploaded file if there's an error
          // if (req.file) {
          //   fs.unlinkSync(req.file.path);
          // }

          return res.status(500).json({
            success: false,
            message: "Failed to update profile"
          });
        }

        // Get the updated lecturer data
        const getLecturerSql = `
          SELECT 
            u.*,
            f.full_name as faculty_name,
            f.department as faculty_department,
            f.position as faculty_position,
            DATE_FORMAT(u.created_at, '%Y-%m-%d %H:%i:%s') as created_at_formatted,
            DATE_FORMAT(u.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at_formatted,
            DATE_FORMAT(u.last_login, '%Y-%m-%d %H:%i:%s') as last_login_formatted,
            (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1) as assigned_modules_count,
            (SELECT COUNT(*) FROM lecturer_modules WHERE lecturer_id = u.id AND is_active = 1 AND is_primary = 1) as primary_modules_count
          FROM users u
          LEFT JOIN faculty f ON u.faculty_id = f.id
          WHERE u.id = ?
        `;

        db.query(getLecturerSql, [req.session.user.id], (err, lecturerResults) => {
          if (err) {
            console.error("Get updated lecturer error:", err);
            return res.json({
              success: true,
              message: "Profile updated successfully but failed to retrieve updated data"
            });
          }

          const lecturerData = { ...lecturerResults[0] };
          delete lecturerData.password;

          // Update session data
          req.session.user.full_name = lecturerData.full_name;
          req.session.user.email = lecturerData.email;
          req.session.user.profile_image = lecturerData.profile_image;

          res.json({
            success: true,
            message: "Profile updated successfully",
            lecturer: lecturerData
          });
        });
      });
    });
  });
});

// PUT change password for lecturer
app.put('/api/acc/profile/change-password', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const { current_password, new_password, confirm_password } = req.body;

  // Validation
  if (!current_password || !new_password || !confirm_password) {
    return res.status(400).json({
      success: false,
      message: "All password fields are required"
    });
  }

  if (new_password !== confirm_password) {
    return res.status(400).json({
      success: false,
      message: "New passwords do not match"
    });
  }

  if (new_password.length < 6) {
    return res.status(400).json({
      success: false,
      message: "New password must be at least 6 characters long"
    });
  }

  // Get current password
  const getPasswordSql = 'SELECT password FROM users WHERE id = ?';
  db.query(getPasswordSql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Get password error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Lecturer not found"
      });
    }

    // Verify current password
    const currentHashedPassword = results[0].password;
    // Note: Use bcrypt.compare() here if you're using bcrypt
    if (current_password !== currentHashedPassword) {
      return res.status(400).json({
        success: false,
        message: "Current password is incorrect"
      });
    }

    // Hash new password
    const hashedNewPassword = new_password; // Simple for demo, use bcrypt in production

    // Update password
    const updateSql = 'UPDATE users SET password = ?, updated_at = NOW() WHERE id = ?';

    db.query(updateSql, [hashedNewPassword, req.session.user.id], (err, result) => {
      if (err) {
        console.error("Change password error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to change password"
        });
      }

      res.json({
        success: true,
        message: "Password changed successfully"
      });
    });
  });
});

// GET lecturer's assigned modules
app.get('/api/lecturer/assigned-modules', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(403).json({ success: false, message: "Unauthorized" });
  }

  const sql = `
    SELECT 
      lm.*,
      m.module_code,
      m.module_name,
      m.credits,
      m.semester,
      m.year_level,
      m.status as module_status,
      DATE_FORMAT(lm.assigned_at, '%Y-%m-%d %H:%i:%s') as assigned_at_formatted
    FROM lecturer_modules lm
    JOIN modules m ON lm.module_id = m.id
    WHERE lm.lecturer_id = ? AND lm.is_active = 1
    ORDER BY lm.is_primary DESC, m.module_code
  `;

  db.query(sql, [req.session.user.id], (err, results) => {
    if (err) {
      console.error("Lecturer modules fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// ==================== ATTENDANCE SYSTEM ENDPOINTS ====================

// GET faculties list (for dropdown - from faculty table)
app.get('/api/lecturer/faculties', (req, res) => {
  const lecturerId = req.session.user.id;

  const sql = `
    SELECT DISTINCT 
      f.id,
      f.full_name as name,
      f.department,
      f.position
    FROM faculty f
    JOIN modules m ON f.id = m.faculty_id
    JOIN lecturer_modules lm ON m.id = lm.module_id
    WHERE lm.lecturer_id = ?
      AND f.status = 'active'
    GROUP BY f.id, f.department
    ORDER BY f.department
  `;

  db.query(sql, [lecturerId], (err, faculties) => {
    if (err) {
      console.error("Faculties fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      faculties: faculties
    });
  });
});

// GET modules by faculty
app.get('/api/lecturer/faculties/:facultyId/modules', (req, res) => {
  const lecturerId = req.session.user.id;
  const facultyId = req.params.facultyId;

  const sql = `
    SELECT 
      m.id,
      m.module_code,
      m.module_name,
      m.semester,
      m.year_level,
      m.credits,
      (SELECT COUNT(*) FROM student_modules WHERE module_id = m.id AND status IN ('enrolled', 'active')) as student_count
    FROM modules m
    JOIN lecturer_modules lm ON m.id = lm.module_id
    WHERE lm.lecturer_id = ?
      AND m.faculty_id = ?
      AND m.status = 'active'
    ORDER BY m.semester, m.year_level, m.module_code
  `;

  db.query(sql, [lecturerId, facultyId], (err, modules) => {
    if (err) {
      console.error("Modules fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      modules: modules
    });
  });
});

// GET students by module
app.get('/api/lecturer/modules/:moduleId/students', (req, res) => {
  const lecturerId = req.session.user.id;
  const moduleId = req.params.moduleId;

  // First verify lecturer has access to this module
  const verifySql = `
    SELECT lm.id 
    FROM lecturer_modules lm
    WHERE lm.lecturer_id = ? AND lm.module_id = ?
  `;

  db.query(verifySql, [lecturerId, moduleId], (err, verifyResult) => {
    if (err) {
      console.error("Verify module access error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Access denied or module not found"
      });
    }

    // Get students enrolled in this module
    const studentsSql = `
      SELECT 
        u.id as student_id,
        u.full_name,
        u.email,
        u.phone,
        s.registration_number,
        s.program,
        s.level,
        s.year_of_study,
        sm.enrollment_date,
        sm.status as enrollment_status,
        (SELECT COUNT(*) FROM attendance 
         WHERE student_id = u.id 
         AND module_id = ? 
         AND status = 'present') as total_present,
        (SELECT COUNT(*) FROM attendance 
         WHERE student_id = u.id 
         AND module_id = ?) as total_classes
      FROM student_modules sm
      JOIN users u ON sm.student_id = u.id
      JOIN students s ON u.id = s.user_id
      WHERE sm.module_id = ?
        AND sm.status IN ('enrolled', 'active')
      ORDER BY u.full_name
    `;

    db.query(studentsSql, [moduleId, moduleId, moduleId], (err, students) => {
      if (err) {
        console.error("Students fetch error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      // Get recent attendance for this module
      const recentAttendanceSql = `
        SELECT 
          a.attendance_date,
          COUNT(CASE WHEN a.status = 'present' THEN 1 END) as present_count,
          COUNT(CASE WHEN a.status = 'absent' THEN 1 END) as absent_count
        FROM attendance a
        WHERE a.module_id = ?
          AND a.attendance_date >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)
        GROUP BY a.attendance_date
        ORDER BY a.attendance_date DESC
        LIMIT 10
      `;

      db.query(recentAttendanceSql, [moduleId], (err, recentAttendance) => {
        if (err) {
          console.error("Recent attendance fetch error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        // Get today's attendance if exists
        const today = new Date().toISOString().split('T')[0];
        const todaysAttendanceSql = `
          SELECT 
            student_id,
            status,
            remark
          FROM attendance
          WHERE module_id = ?
            AND attendance_date = ?
        `;

        db.query(todaysAttendanceSql, [moduleId, today], (err, todaysAttendance) => {
          if (err) {
            console.error("Today's attendance fetch error:", err);
            return res.status(500).json({
              success: false,
              message: "Database error"
            });
          }

          // Format students with today's attendance status
          const studentsWithAttendance = students.map(student => {
            const todayRecord = todaysAttendance.find(a => a.student_id === student.student_id);
            return {
              ...student,
              today_status: todayRecord ? todayRecord.status : null,
              today_remark: todayRecord ? todayRecord.remark : null,
              attendance_percentage: student.total_classes > 0
                ? Math.round((student.total_present / student.total_classes) * 100)
                : 0
            };
          });

          res.json({
            success: true,
            students: studentsWithAttendance,
            recent_attendance: recentAttendance,
            module_id: parseInt(moduleId),
            today_date: today,
            total_students: students.length,
            todays_attendance_count: todaysAttendance.length
          });
        });
      });
    });
  });
});

// POST mark attendance for multiple students
app.post('/api/lecturer/attendance/mark', (req, res) => {
  const lecturerId = req.session.user.id;
  const { module_id, attendance_date, attendance_data } = req.body;

  // console.log('Attendance data received:', { module_id, attendance_date, attendance_data });

  if (!module_id || !attendance_date || !attendance_data || !Array.isArray(attendance_data)) {
    return res.status(400).json({
      success: false,
      message: "Module ID, date, and attendance data are required"
    });
  }

  // Verify lecturer has access to this module
  const verifySql = `
    SELECT lm.id 
    FROM lecturer_modules lm
    WHERE lm.lecturer_id = ? AND lm.module_id = ?
  `;

  db.query(verifySql, [lecturerId, module_id], (err, verifyResult) => {
    if (err) {
      console.error("Verify module access error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Access denied or module not found"
      });
    }

    // Start transaction
    db.query('START TRANSACTION', (err) => {
      if (err) {
        console.error("Transaction start error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      const errors = [];
      let successCount = 0;

      // Process each student attendance
      const processAttendance = (index) => {
        if (index >= attendance_data.length) {
          // All processed
          if (errors.length > 0) {
            db.query('ROLLBACK', (rollbackErr) => {
              if (rollbackErr) console.error("Rollback error:", rollbackErr);
              res.status(400).json({
                success: false,
                message: "Some attendance records failed",
                errors: errors,
                success_count: successCount
              });
            });
          } else {
            db.query('COMMIT', (commitErr) => {
              if (commitErr) {
                console.error("Commit error:", commitErr);
                res.status(500).json({
                  success: false,
                  message: "Database error"
                });
              } else {
                res.json({
                  success: true,
                  message: `Attendance marked successfully for ${successCount} students`,
                  marked_count: successCount
                });
              }
            });
          }
          return;
        }

        const attendance = attendance_data[index];
        const { student_id, status, remark } = attendance;

        if (!student_id || !status) {
          errors.push(`Record ${index + 1}: Student ID and status are required`);
          processAttendance(index + 1);
          return;
        }

        // Check if student is enrolled in module
        const checkEnrollmentSql = `
          SELECT id FROM student_modules 
          WHERE student_id = ? AND module_id = ? AND status IN ('enrolled', 'active')
        `;

        db.query(checkEnrollmentSql, [student_id, module_id], (err, enrollmentResult) => {
          if (err) {
            errors.push(`Record ${index + 1}: ${err.message}`);
            processAttendance(index + 1);
            return;
          }

          if (enrollmentResult.length === 0) {
            errors.push(`Record ${index + 1}: Student not enrolled in this module`);
            processAttendance(index + 1);
            return;
          }

          // Check if attendance already exists for this date
          const checkExistingSql = `
            SELECT id FROM attendance 
            WHERE student_id = ? AND module_id = ? AND attendance_date = ?
          `;

          db.query(checkExistingSql, [student_id, module_id, attendance_date], (err, existingResult) => {
            if (err) {
              errors.push(`Record ${index + 1}: ${err.message}`);
              processAttendance(index + 1);
              return;
            }

            if (existingResult.length > 0) {
              // Update existing attendance
              const updateSql = `
                UPDATE attendance 
                SET status = ?, remark = ?, recorded_by = ?, updated_at = NOW()
                WHERE id = ?
              `;

              db.query(updateSql, [status, remark || '', lecturerId, existingResult[0].id], (err, updateResult) => {
                if (err) {
                  errors.push(`Record ${index + 1}: ${err.message}`);
                } else {
                  successCount++;
                }
                processAttendance(index + 1);
              });
            } else {
              // Insert new attendance
              const insertSql = `
                INSERT INTO attendance (student_id, module_id, attendance_date, status, remark, recorded_by)
                VALUES (?, ?, ?, ?, ?, ?)
              `;

              db.query(insertSql, [student_id, module_id, attendance_date, status, remark || '', lecturerId], (err, insertResult) => {
                if (err) {
                  errors.push(`Record ${index + 1}: ${err.message}`);
                } else {
                  successCount++;
                }
                processAttendance(index + 1);
              });
            }
          });
        });
      };

      // Start processing
      processAttendance(0);
    });
  });
});


// Get accountant info
app.get('/api/accountant/info', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const accountantId = req.session.user.id;

  const sql = `
    SELECT 
      u.full_name,
      u.email,
      u.profile_image
    FROM users u
    WHERE u.id = ? AND u.role = 'accountant'
  `;

  db.query(sql, [accountantId], (err, results) => {
    if (err) {
      console.error("Accountant info fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      accountant: results[0] || {}
    });
  });
});

// Get all faculties
app.get('/api/faculties', (req, res) => {
  const sql = `
    SELECT 
      id,
      full_name,
      department,
      email,
      phone,
      position,
      qualification,
      bio,
      profile_image,
      status
    FROM faculty
    WHERE status = 'active'
    ORDER BY department
  `;

  db.query(sql, (err, faculties) => {
    if (err) {
      console.error("Faculties fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      faculties: faculties
    });
  });
});

// Get all students with fee info
app.get('/api/accountant/students', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const sql = `
    SELECT 
      s.id,
      s.user_id,
      s.registration_number,
      s.faculty_id,
      s.level,
      s.year_of_study,
      s.phone,
      s.address,
      s.date_of_birth,
      s.gender,
      s.emergency_contact,
      s.created_at,
      s.updated_at,
      u.full_name,
      u.email,
      u.status as user_status,
      f.department,
      COALESCE((
        SELECT SUM(f2.balance) 
        FROM fees f2 
        WHERE f2.student_id = s.id AND f2.status != 'paid'
      ), 0) as total_balance
    FROM students s
    JOIN users u ON s.user_id = u.id
    LEFT JOIN faculty f ON s.faculty_id = f.id
    WHERE u.role = 'student' AND u.status = 'active'
    ORDER BY u.full_name
  `;

  db.query(sql, (err, students) => {
    if (err) {
      console.error("Students fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      students: students
    });
  });
});

// Get statistics
app.get('/api/accountant/stats', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const statsSql = `
    SELECT 
      (SELECT COUNT(*) FROM students) as total_students,
      (SELECT COUNT(*) FROM fees) as total_fees,
      (SELECT COALESCE(SUM(paid_amount), 0) FROM fees) as total_collected,
      (SELECT COALESCE(SUM(balance), 0) FROM fees WHERE status != 'paid') as total_pending,
      (SELECT COUNT(*) FROM fees WHERE due_date < CURDATE() AND status != 'paid') as overdue_fees
  `;

  db.query(statsSql, (err, statsResults) => {
    if (err) {
      console.error("Stats fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    const stats = statsResults[0] || {};

    res.json({
      success: true,
      stats: {
        totalStudents: stats.total_students || 0,
        totalFees: stats.total_fees || 0,
        totalCollected: stats.total_collected || 0,
        totalPending: stats.total_pending || 0,
        overdueFees: stats.overdue_fees || 0
      }
    });
  });
});

// Get fee structures
app.get('/api/accountant/fee-structures', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const sql = `
    SELECT 
      fs.id,
      fs.fee_name,
      fs.faculty_id,
      fs.level,
      fs.amount,
      fs.fee_type,
      fs.is_active,
      DATE_FORMAT(fs.created_at, '%Y-%m-%d') as created_at,
      f.department
    FROM fee_structure fs
    LEFT JOIN faculty f ON fs.faculty_id = f.id
    WHERE fs.is_active = 1
    ORDER BY fs.level, fs.fee_name
  `;

  db.query(sql, (err, feeStructures) => {
    if (err) {
      console.error("Fee structures fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      feeStructures: feeStructures
    });
  });
});

// Get student fees
app.get('/api/accountant/students/:studentId/fees', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const studentId = req.params.studentId;

  const sql = `
    SELECT 
      f.id,
      f.fee_structure_id,
      f.academic_year,
      f.semester,
      f.total_amount,
      f.paid_amount,
      f.balance,
      f.status,
      DATE_FORMAT(f.due_date, '%Y-%m-%d') as due_date,
      DATE_FORMAT(f.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      DATE_FORMAT(f.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at,
      fs.fee_name,
      fs.fee_type,
      fs.level,
      fs.amount as fee_amount
    FROM fees f
    JOIN fee_structure fs ON f.fee_structure_id = fs.id
    WHERE f.student_id = ?
    ORDER BY f.academic_year DESC, f.semester, f.created_at DESC
  `;

  db.query(sql, [studentId], (err, fees) => {
    if (err) {
      console.error("Student fees fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      fees: fees
    });
  });
});

// Add fee to student
app.post('/api/accountant/students/:studentId/fees', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const studentId = req.params.studentId;
  const { fee_structure_id, academic_year, semester, total_amount, due_date } = req.body;

  // Validate input
  if (!fee_structure_id || !academic_year || !semester || !total_amount || !due_date) {
    return res.status(400).json({
      success: false,
      message: "All fields are required"
    });
  }

  // Check if student exists
  const checkStudentSql = `SELECT id FROM students WHERE id = ?`;
  db.query(checkStudentSql, [studentId], (err, studentResults) => {
    if (err || studentResults.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Student not found"
      });
    }

    // Check if fee structure exists
    const checkFeeStructureSql = `SELECT id FROM fee_structure WHERE id = ?`;
    db.query(checkFeeStructureSql, [fee_structure_id], (err, feeStructureResults) => {
      if (err || feeStructureResults.length === 0) {
        return res.status(404).json({
          success: false,
          message: "Fee structure not found"
        });
      }

      // Check if fee already exists for this student, academic year, and semester
      const checkExistingFeeSql = `
        SELECT id FROM fees 
        WHERE student_id = ? 
          AND fee_structure_id = ? 
          AND academic_year = ? 
          AND semester = ?
      `;

      db.query(checkExistingFeeSql, [studentId, fee_structure_id, academic_year, semester], (err, existingFeeResults) => {
        if (err) {
          console.error("Fee check error:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        if (existingFeeResults.length > 0) {
          return res.status(400).json({
            success: false,
            message: "Fee already exists for this student, academic year, and semester"
          });
        }

        // Add fee
        const addFeeSql = `
          INSERT INTO fees (
            student_id,
            fee_structure_id,
            academic_year,
            semester,
            total_amount,
            paid_amount,
            balance,
            status,
            due_date,
            created_at,
            updated_at
          ) VALUES (?, ?, ?, ?, ?, 0, ?, 'pending', ?, NOW(), NOW())
        `;

        const balance = parseFloat(total_amount);

        db.query(addFeeSql, [
          studentId,
          fee_structure_id,
          academic_year,
          semester,
          parseFloat(total_amount),
          balance,
          due_date
        ], (err, result) => {
          if (err) {
            console.error("Add fee error:", err);
            return res.status(500).json({
              success: false,
              message: "Failed to add fee"
            });
          }

          res.json({
            success: true,
            message: "Fee added successfully",
            fee_id: result.insertId
          });
        });
      });
    });
  });
});


// Process payment for a fee
app.post('/api/accountant/fees/:feeId/payments', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const feeId = req.params.feeId;
  const accountantId = req.session.user.id;
  const { student_id, amount, payment_method, receipt_number, notes } = req.body;

  // console.log('Payment request:', {
  //   feeId,
  //   accountantId,
  //   amount,
  //   payment_method,
  //   receipt_number,
  //   body: req.body
  // });

  // Validate input
  if (!amount || parseFloat(amount) <= 0) {
    return res.status(400).json({
      success: false,
      message: "Valid payment amount is required"
    });
  }

  if (!receipt_number) {
    return res.status(400).json({
      success: false,
      message: "Receipt number is required"
    });
  }

  // First, get the current fee details
  const getFeeSql = `
    SELECT 
      id, 
      student_id, 
      total_amount, 
      paid_amount, 
      balance, 
      status 
    FROM fees 
    WHERE id = ?
  `;

  db.query(getFeeSql, [feeId], (err, feeResults) => {
    if (err) {
      console.error("Fee fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (feeResults.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Fee not found"
      });
    }

    const fee = feeResults[0];
    const paymentAmount = parseFloat(amount);

    // console.log('Current fee details:', {
    //   total_amount: fee.total_amount,
    //   paid_amount: fee.paid_amount,
    //   current_balance: fee.balance,
    //   payment_amount: paymentAmount
    // });

    // Validate payment amount
    if (paymentAmount > fee.balance) {
      return res.status(400).json({
        success: false,
        message: `Payment amount (${paymentAmount}) cannot exceed balance (${fee.balance})`
      });
    }

    // Calculate new amounts - IMPORTANT: Balance should be total_amount minus (paid_amount + new_payment)
    const newPaidAmount = parseFloat(fee.paid_amount) + paymentAmount;
    const newBalance = parseFloat(fee.total_amount) - newPaidAmount;
    const newStatus = newBalance <= 0 ? 'paid' : 'pending';

    // console.log('Calculated new values:', {
    //   newPaidAmount,
    //   newBalance,
    //   newStatus,
    //   calculation: `${fee.total_amount} - (${fee.paid_amount} + ${paymentAmount}) = ${newBalance}`
    // });

    // Update fee with new balance and paid amount
    const updateFeeSql = `
      UPDATE fees 
      SET 
        paid_amount = ?,
        balance = ?,
        status = ?,
        updated_at = NOW()
      WHERE id = ?
    `;

    // console.log('Update SQL:', updateFeeSql);
    // console.log('Update values:', [newPaidAmount, newBalance, newStatus, feeId]);

    db.query(updateFeeSql, [newPaidAmount, newBalance, newStatus, feeId], (err, updateResult) => {
      if (err) {
        console.error("Update fee error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to update fee balance"
        });
      }

      // console.log('Update result:', {
      //   affectedRows: updateResult.affectedRows,
      //   changedRows: updateResult.changedRows
      // });

      // Verify the update worked
      const verifySql = `SELECT paid_amount, balance, status FROM fees WHERE id = ?`;
      db.query(verifySql, [feeId], (verifyErr, verifyResults) => {
        if (verifyErr) {
          console.error("Verify error:", verifyErr);
        } else if (verifyResults.length > 0) {
          console.log('Verified update:', verifyResults[0]);
        }
      });

      // Record payment in payments table
      const recordPaymentSql = `
        INSERT INTO payments (
          fee_id,
          student_id,
          amount,
          payment_date,
          payment_method,
          receipt_number,
          received_by,
          created_at
        ) VALUES (?, ?, ?, NOW(), ?, ?, ?, NOW())
      `;

      const actualStudentId = student_id || fee.student_id;

      // console.log('Recording payment with student_id:', actualStudentId);

      db.query(recordPaymentSql, [
        feeId,
        actualStudentId,
        paymentAmount,
        payment_method,
        receipt_number,
        accountantId
      ], (err, paymentResult) => {
        if (err) {
          console.error("Record payment error:", err);
          return res.status(500).json({
            success: false,
            message: "Failed to record payment"
          });
        }

        // console.log('Payment recorded successfully:', {
        //   payment_id: paymentResult.insertId
        // });

        res.json({
          success: true,
          message: "Payment processed successfully",
          payment_id: paymentResult.insertId,
          fee_details: {
            original_total: fee.total_amount,
            original_paid: fee.paid_amount,
            original_balance: fee.balance,
            payment_made: paymentAmount,
            new_paid_amount: newPaidAmount,
            new_balance: newBalance,
            new_status: newStatus
          }
        });
      });
    });
  });
});
// Get student payment history
app.get('/api/accountant/students/:studentId/payments', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const studentId = req.params.studentId;

  const sql = `
    SELECT 
      p.id,
      p.fee_id,
      p.student_id,
      p.amount,
      DATE_FORMAT(p.payment_date, '%Y-%m-%d %H:%i:%s') as payment_date,
      p.payment_method,
      p.receipt_number,
      p.received_by,
      p.image,
      DATE_FORMAT(p.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
      u.full_name as received_by_name,
      fs.fee_name,
      f.academic_year,
      f.semester
    FROM payments p
    LEFT JOIN users u ON p.received_by = u.id
    LEFT JOIN fees f ON p.fee_id = f.id
    LEFT JOIN fee_structure fs ON f.fee_structure_id = fs.id
    WHERE p.student_id = ?
    ORDER BY p.payment_date DESC, p.created_at DESC
  `;

  db.query(sql, [studentId], (err, payments) => {
    if (err) {
      console.error("Payments fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      payments: payments
    });
  });
});

// Delete a fee
app.delete('/api/accountant/fees/:feeId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const feeId = req.params.feeId;

  // Check if fee exists
  const checkFeeSql = `SELECT id FROM fees WHERE id = ?`;
  db.query(checkFeeSql, [feeId], (err, feeResults) => {
    if (err || feeResults.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Fee not found"
      });
    }

    // Check if payments have been made
    const checkPaymentsSql = `SELECT id FROM payments WHERE fee_id = ?`;
    db.query(checkPaymentsSql, [feeId], (err, paymentResults) => {
      if (err) {
        console.error("Check payments error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (paymentResults.length > 0) {
        return res.status(400).json({
          success: false,
          message: "Cannot delete fee with payment history"
        });
      }

      // Delete fee
      const deleteFeeSql = `DELETE FROM fees WHERE id = ?`;
      db.query(deleteFeeSql, [feeId], (err, result) => {
        if (err) {
          console.error("Delete fee error:", err);
          return res.status(500).json({
            success: false,
            message: "Failed to delete fee"
          });
        }

        res.json({
          success: true,
          message: "Fee deleted successfully"
        });
      });
    });
  });
});


// In your backend server file (app.js or server.js)

// Get fee structure statistics
app.get('/api/accountant/fee-structure-stats', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const statsSql = `
    SELECT 
      COUNT(*) as totalFees,
      SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END) as activeFees,
      SUM(amount) as totalAmount,
      AVG(amount) as averageAmount
    FROM fee_structure
  `;

  const facultyStatsSql = `
    SELECT 
      f.department,
      COUNT(fs.id) as fee_count
    FROM faculty f
    LEFT JOIN fee_structure fs ON f.id = fs.faculty_id
    GROUP BY f.id, f.department
    HAVING fee_count > 0
    ORDER BY fee_count DESC
    LIMIT 5
  `;

  db.query(statsSql, (err, statsResult) => {
    if (err) {
      console.error("Stats fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    db.query(facultyStatsSql, (err, facultyResult) => {
      if (err) {
        console.error("Faculty stats error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        stats: {
          totalFees: statsResult[0]?.totalFees || 0,
          activeFees: statsResult[0]?.activeFees || 0,
          totalAmount: statsResult[0]?.totalAmount || 0,
          averageAmount: statsResult[0]?.averageAmount || 0,
          feesByFaculty: facultyResult || []
        }
      });
    });
  });
});

// Create fee structure
app.post('/api/accountant/fee-structures', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const { fee_name, faculty_id, level, amount, fee_type, is_active } = req.body;

  // Validate required fields
  if (!fee_name || !level || !amount || !fee_type) {
    return res.status(400).json({
      success: false,
      message: "Fee name, level, amount, and fee type are required"
    });
  }

  // Check if fee structure already exists for same faculty and level
  const checkSql = `
    SELECT id FROM fee_structure 
    WHERE fee_name = ? 
    AND (faculty_id = ? OR (faculty_id IS NULL AND ? IS NULL))
    AND level = ?
    AND fee_type = ?
  `;

  db.query(checkSql, [fee_name, faculty_id || null, faculty_id || null, level, fee_type], (err, results) => {
    if (err) {
      console.error("Check fee structure error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length > 0) {
      return res.status(400).json({
        success: false,
        message: "A fee structure with this name already exists for this faculty and level"
      });
    }

    // Insert new fee structure
    const insertSql = `
      INSERT INTO fee_structure 
      (fee_name, faculty_id, level, amount, fee_type, is_active, created_at)
      VALUES (?, ?, ?, ?, ?, ?, NOW())
    `;

    db.query(insertSql, [
      fee_name,
      faculty_id || null,
      level,
      amount,
      fee_type,
      is_active || 1
    ], (err, result) => {
      if (err) {
        console.error("Create fee structure error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to create fee structure"
        });
      }

      res.json({
        success: true,
        message: "Fee structure created successfully",
        feeId: result.insertId
      });
    });
  });
});

// Update fee structure
app.put('/api/accountant/fee-structures/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const feeId = req.params.id;
  const { fee_name, faculty_id, level, amount, fee_type, is_active } = req.body;

  // Validate required fields
  if (!fee_name || !level || !amount || !fee_type) {
    return res.status(400).json({
      success: false,
      message: "Fee name, level, amount, and fee type are required"
    });
  }

  // Check if fee structure exists
  const checkSql = `SELECT id FROM fee_structure WHERE id = ?`;

  db.query(checkSql, [feeId], (err, results) => {
    if (err) {
      console.error("Check fee structure error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Fee structure not found"
      });
    }

    // Check for duplicate (excluding current record)
    const duplicateSql = `
      SELECT id FROM fee_structure 
      WHERE fee_name = ? 
      AND (faculty_id = ? OR (faculty_id IS NULL AND ? IS NULL))
      AND level = ?
      AND fee_type = ?
      AND id != ?
    `;

    db.query(duplicateSql, [fee_name, faculty_id || null, faculty_id || null, level, fee_type, feeId], (err, duplicateResults) => {
      if (err) {
        console.error("Duplicate check error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      if (duplicateResults.length > 0) {
        return res.status(400).json({
          success: false,
          message: "A fee structure with this name already exists for this faculty and level"
        });
      }

      // Update fee structure
      const updateSql = `
        UPDATE fee_structure 
        SET fee_name = ?, 
            faculty_id = ?, 
            level = ?, 
            amount = ?, 
            fee_type = ?, 
            is_active = ? 
        WHERE id = ?
      `;

      db.query(updateSql, [
        fee_name,
        faculty_id || null,
        level,
        amount,
        fee_type,
        is_active || 1,
        feeId
      ], (err, result) => {
        if (err) {
          console.error("Update fee structure error:", err);
          return res.status(500).json({
            success: false,
            message: "Failed to update fee structure"
          });
        }

        res.json({
          success: true,
          message: "Fee structure updated successfully"
        });
      });
    });
  });
});

// Delete fee structure
app.delete('/api/accountant/fee-structures/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const feeId = req.params.id;

  // Check if fee structure is being used in student fees
  const checkUsageSql = `SELECT COUNT(*) as usage_count FROM fees WHERE fee_structure_id = ?`;

  db.query(checkUsageSql, [feeId], (err, results) => {
    if (err) {
      console.error("Check usage error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results[0].usage_count > 0) {
      return res.status(400).json({
        success: false,
        message: "Cannot delete fee structure that is being used by students. Deactivate it instead."
      });
    }

    // Delete fee structure
    const deleteSql = `DELETE FROM fee_structure WHERE id = ?`;

    db.query(deleteSql, [feeId], (err, result) => {
      if (err) {
        console.error("Delete fee structure error:", err);
        return res.status(500).json({
          success: false,
          message: "Failed to delete fee structure"
        });
      }

      if (result.affectedRows === 0) {
        return res.status(404).json({
          success: false,
          message: "Fee structure not found"
        });
      }

      res.json({
        success: true,
        message: "Fee structure deleted successfully"
      });
    });
  });
});

// Toggle fee structure status
app.patch('/api/accountant/fee-structures/:id/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'accountant') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Accountant access only"
    });
  }

  const feeId = req.params.id;
  const { is_active } = req.body;

  // Update status
  const updateSql = `
    UPDATE fee_structure 
    SET is_active = ? 
    WHERE id = ?
  `;

  db.query(updateSql, [is_active, feeId], (err, result) => {
    if (err) {
      console.error("Toggle status error:", err);
      return res.status(500).json({
        success: false,
        message: "Failed to update fee structure status"
      });
    }

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: "Fee structure not found"
      });
    }

    res.json({
      success: true,
      message: "Fee structure status updated successfully"
    });
  });
});

// ==================== LECTURER LIVE CLASSES ROUTES ====================
// All endpoints use /api/v2/new/lecturer/ prefix for uniqueness

// Get all modules taught by lecturer
app.get('/api/v2/new/lecturer/teaching-modules', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;

  const sql = `
        SELECT 
            m.*,
            lm.is_primary,
            f.full_name as faculty_name
        FROM modules m
        INNER JOIN lecturer_modules lm ON m.id = lm.module_id
        LEFT JOIN faculty f ON m.faculty_id = f.id
        WHERE lm.lecturer_id = ? AND lm.is_active = 1
        ORDER BY m.module_name ASC
    `;

  db.query(sql, [lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching lecturer modules:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      modules: results
    });
  });
});

// Get all live classes created by lecturer
app.get('/api/v2/new/lecturer/scheduled-sessions', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;

  const sql = `
        SELECT 
            lc.*,
            m.module_code,
            m.module_name,
            m.credits as module_credits,
            f.full_name as faculty_name,
            f.department,
            u.full_name as lecturer_name,
            u.email as lecturer_email,
            DATE_FORMAT(lc.class_date, '%Y-%m-%d') as class_date,
            DATE_FORMAT(lc.start_time, '%H:%i:%s') as start_time,
            DATE_FORMAT(lc.end_time, '%H:%i:%s') as end_time,
            DATE_FORMAT(lc.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
            DATE_FORMAT(lc.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
        FROM live_classes lc
        LEFT JOIN modules m ON lc.module_id = m.id
        LEFT JOIN faculty f ON lc.faculty_id = f.id
        LEFT JOIN users u ON lc.lecturer_id = u.id
        WHERE lc.lecturer_id = ?
        ORDER BY 
            CASE 
                WHEN lc.status = 'ongoing' THEN 1
                WHEN lc.status = 'scheduled' AND lc.class_date >= CURDATE() THEN 2
                WHEN lc.status = 'scheduled' AND lc.class_date < CURDATE() THEN 3
                WHEN lc.status = 'completed' THEN 4
                WHEN lc.status = 'cancelled' THEN 5
                ELSE 6
            END,
            lc.class_date ASC,
            lc.start_time ASC
    `;

  db.query(sql, [lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching lecturer live classes:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    // Update status based on current time for scheduled classes
    const now = new Date();
    const currentDate = now.toISOString().split('T')[0];
    const currentTime = now.toTimeString().split(' ')[0];

    const updatedClasses = results.map(classItem => {
      if (classItem.status === 'scheduled') {
        if (classItem.class_date < currentDate) {
          classItem.status = 'completed';
        } else if (classItem.class_date === currentDate) {
          if (classItem.end_time < currentTime) {
            classItem.status = 'completed';
          } else if (classItem.start_time <= currentTime && classItem.end_time >= currentTime) {
            classItem.status = 'ongoing';
          }
        }
      }
      return classItem;
    });

    res.json({
      success: true,
      sessions: updatedClasses
    });
  });
});

// Get single live class details
app.get('/api/v2/new/lecturer/session-details/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const sessionId = req.params.id;
  const lecturerId = req.session.user.id;

  const sql = `
        SELECT 
            lc.*,
            m.module_code,
            m.module_name,
            m.credits as module_credits,
            m.semester,
            m.year_level,
            m.description as module_description,
            f.full_name as faculty_name,
            f.department,
            u.full_name as lecturer_name,
            u.email as lecturer_email,
            DATE_FORMAT(lc.class_date, '%Y-%m-%d') as class_date,
            DATE_FORMAT(lc.start_time, '%H:%i:%s') as start_time,
            DATE_FORMAT(lc.end_time, '%H:%i:%s') as end_time,
            DATE_FORMAT(lc.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
            DATE_FORMAT(lc.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
        FROM live_classes lc
        LEFT JOIN modules m ON lc.module_id = m.id
        LEFT JOIN faculty f ON lc.faculty_id = f.id
        LEFT JOIN users u ON lc.lecturer_id = u.id
        WHERE lc.id = ? AND lc.lecturer_id = ?
    `;

  db.query(sql, [sessionId, lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching session details:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Session not found"
      });
    }

    res.json({
      success: true,
      session: results[0]
    });
  });
});

// Create new live class
app.post('/api/v2/new/lecturer/create-session', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const lecturerId = req.session.user.id;
  const {
    session_title,
    session_description,
    module_id,
    faculty_id,
    session_date,
    start_time,
    end_time,
    meeting_link,
    session_status = 'scheduled'
  } = req.body;

  // Validate required fields
  if (!session_title || !session_date || !start_time || !end_time || !meeting_link) {
    return res.status(400).json({
      success: false,
      message: "Missing required fields"
    });
  }

  // Validate date is not in past
  const today = new Date().toISOString().split('T')[0];
  if (session_date < today) {
    return res.status(400).json({
      success: false,
      message: "Session date cannot be in the past"
    });
  }

  // Validate end time is after start time
  if (end_time <= start_time) {
    return res.status(400).json({
      success: false,
      message: "End time must be after start time"
    });
  }

  const sql = `
        INSERT INTO live_classes (
            lecturer_id,
            module_id,
            faculty_id,
            class_title,
            class_description,
            meet_link,
            class_date,
            start_time,
            end_time,
            status,
            created_at,
            updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
    `;

  db.query(
    sql,
    [
      lecturerId,
      module_id || null,
      faculty_id || null,
      session_title,
      session_description || null,
      meeting_link,
      session_date,
      start_time,
      end_time,
      session_status
    ],
    (err, result) => {
      if (err) {
        console.error("Error creating live session:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Live session created successfully",
        sessionId: result.insertId
      });
    }
  );
});

// Update live class
app.put('/api/v2/new/lecturer/update-session/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const sessionId = req.params.id;
  const lecturerId = req.session.user.id;
  const {
    session_title,
    session_description,
    module_id,
    faculty_id,
    session_date,
    start_time,
    end_time,
    meeting_link,
    session_status
  } = req.body;

  // First verify that this session belongs to the lecturer
  const verifySql = "SELECT * FROM live_classes WHERE id = ? AND lecturer_id = ?";

  db.query(verifySql, [sessionId, lecturerId], (err, results) => {
    if (err) {
      console.error("Error verifying session ownership:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Session not found or you don't have permission to edit it"
      });
    }

    // Validate date is not in past (allow editing if it's today or future)
    const today = new Date().toISOString().split('T')[0];
    if (session_date && session_date < today) {
      return res.status(400).json({
        success: false,
        message: "Session date cannot be in the past"
      });
    }

    // Validate end time is after start time
    if (start_time && end_time && end_time <= start_time) {
      return res.status(400).json({
        success: false,
        message: "End time must be after start time"
      });
    }

    const updateSql = `
            UPDATE live_classes 
            SET 
                class_title = COALESCE(?, class_title),
                class_description = ?,
                module_id = ?,
                faculty_id = ?,
                class_date = COALESCE(?, class_date),
                start_time = COALESCE(?, start_time),
                end_time = COALESCE(?, end_time),
                meet_link = COALESCE(?, meet_link),
                status = COALESCE(?, status),
                updated_at = NOW()
            WHERE id = ? AND lecturer_id = ?
        `;

    db.query(
      updateSql,
      [
        session_title,
        session_description,
        module_id || null,
        faculty_id || null,
        session_date,
        start_time,
        end_time,
        meeting_link,
        session_status,
        sessionId,
        lecturerId
      ],
      (err, result) => {
        if (err) {
          console.error("Error updating live session:", err);
          return res.status(500).json({
            success: false,
            message: "Database error"
          });
        }

        res.json({
          success: true,
          message: "Live session updated successfully"
        });
      }
    );
  });
});

// Update live class status
app.patch('/api/v2/new/lecturer/session-status/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const sessionId = req.params.id;
  const lecturerId = req.session.user.id;
  const { status } = req.body;

  if (!status || !['scheduled', 'ongoing', 'completed', 'cancelled'].includes(status)) {
    return res.status(400).json({
      success: false,
      message: "Invalid status"
    });
  }

  // Verify ownership
  const verifySql = "SELECT * FROM live_classes WHERE id = ? AND lecturer_id = ?";

  db.query(verifySql, [sessionId, lecturerId], (err, results) => {
    if (err) {
      console.error("Error verifying session ownership:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Session not found"
      });
    }

    const updateSql = `
            UPDATE live_classes 
            SET status = ?, updated_at = NOW()
            WHERE id = ? AND lecturer_id = ?
        `;

    db.query(updateSql, [status, sessionId, lecturerId], (err, result) => {
      if (err) {
        console.error("Error updating session status:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: `Session status updated to ${status}`
      });
    });
  });
});

// Delete live class
app.delete('/api/v2/new/lecturer/remove-session/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized - Lecturer access only"
    });
  }

  const sessionId = req.params.id;
  const lecturerId = req.session.user.id;

  // Verify ownership and prevent deletion of ongoing sessions
  const verifySql = "SELECT * FROM live_classes WHERE id = ? AND lecturer_id = ?";

  db.query(verifySql, [sessionId, lecturerId], (err, results) => {
    if (err) {
      console.error("Error verifying session ownership:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Session not found"
      });
    }

    const classItem = results[0];

    // Don't allow deletion of ongoing sessions
    if (classItem.status === 'ongoing') {
      return res.status(400).json({
        success: false,
        message: "Cannot delete an ongoing session"
      });
    }

    const deleteSql = "DELETE FROM live_classes WHERE id = ? AND lecturer_id = ?";

    db.query(deleteSql, [sessionId, lecturerId], (err, result) => {
      if (err) {
        console.error("Error deleting live session:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Live session deleted successfully"
      });
    });
  });
});

// Get upcoming sessions count for dashboard
app.get('/api/v2/new/lecturer/upcoming-sessions-count', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const lecturerId = req.session.user.id;

  const sql = `
        SELECT COUNT(*) as count
        FROM live_classes
        WHERE lecturer_id = ? 
            AND status = 'scheduled'
            AND class_date >= CURDATE()
    `;

  db.query(sql, [lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching upcoming count:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      count: results[0].count
    });
  });
});

// Get today's live sessions for lecturer
app.get('/api/v2/new/lecturer/today-sessions', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const lecturerId = req.session.user.id;

  const sql = `
        SELECT 
            lc.*,
            m.module_name,
            DATE_FORMAT(lc.start_time, '%H:%i') as start_time,
            DATE_FORMAT(lc.end_time, '%H:%i') as end_time
        FROM live_classes lc
        LEFT JOIN modules m ON lc.module_id = m.id
        WHERE lc.lecturer_id = ? 
            AND lc.class_date = CURDATE()
            AND lc.status IN ('scheduled', 'ongoing')
        ORDER BY lc.start_time ASC
    `;

  db.query(sql, [lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching today's sessions:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      sessions: results
    });
  });
});

// Get live session statistics for lecturer dashboard
app.get('/api/v2/new/lecturer/session-statistics', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const lecturerId = req.session.user.id;

  const sql = `
        SELECT 
            SUM(CASE WHEN status = 'ongoing' THEN 1 ELSE 0 END) as ongoing_count,
            SUM(CASE WHEN status = 'scheduled' AND class_date >= CURDATE() THEN 1 ELSE 0 END) as upcoming_count,
            SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_count,
            SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END) as cancelled_count,
            COUNT(*) as total_count
        FROM live_classes
        WHERE lecturer_id = ?
    `;

  db.query(sql, [lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching session statistics:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      stats: results[0]
    });
  });
});

// Get all faculties for dropdown
app.get('/api/v2/new/lecturer/faculties-list', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const sql = `
        SELECT id, full_name, department 
        FROM faculty 
        WHERE status = 'active' 
        ORDER BY full_name ASC
    `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Error fetching faculties:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.json({
      success: true,
      faculties: results
    });
  });
});

// Get session attendance count (if you have attendance table)
app.get('/api/v2/new/lecturer/session-attendance/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  const sessionId = req.params.id;
  const lecturerId = req.session.user.id;

  // First verify ownership
  const verifySql = "SELECT id FROM live_classes WHERE id = ? AND lecturer_id = ?";

  db.query(verifySql, [sessionId, lecturerId], (err, results) => {
    if (err) {
      console.error("Error verifying session ownership:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Session not found"
      });
    }

    // If you have an attendance table, query it here
    // This is a placeholder - adjust based on your actual attendance table
    const attendanceSql = `
            SELECT COUNT(*) as count
            FROM session_attendance
            WHERE session_id = ?
        `;

    db.query(attendanceSql, [sessionId], (err, attendanceResults) => {
      if (err) {
        console.error("Error fetching attendance:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        attendance: attendanceResults[0]?.count || 0
      });
    });
  });
});


// ==================== LECTURER QUIZ API ENDPOINTS ====================

// Get all quizzes created by lecturer
app.get('/api/v2/lecturer/quizzes', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;

  const sql = `
        SELECT 
            q.id,
            q.title,
            q.description,
            q.time_limit,
            q.lecturer_module_id,
            q.created_by,
            q.status,
            q.max_attempts,
            q.pass_score,
            q.created_at,
            q.updated_at,
            lm.module_id,
            m.module_name,
            m.module_code,
            (SELECT COUNT(*) FROM questions WHERE quiz_id = q.id) as questions_count,
            (SELECT COUNT(DISTINCT student_id) FROM quiz_attempts WHERE quiz_id = q.id) as students_attempted
        FROM quizzes q
        LEFT JOIN lecturer_modules lm ON q.lecturer_module_id = lm.id
        LEFT JOIN modules m ON lm.module_id = m.id
        WHERE q.created_by = ?
        ORDER BY q.created_at DESC
    `;

  db.query(sql, [lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching quizzes:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    // Calculate stats
    const stats = {
      total: results.length,
      published: results.filter(q => q.status === 'published').length,
      draft: results.filter(q => q.status === 'draft').length,
      archived: results.filter(q => q.status === 'archived').length
    };

    res.json({
      success: true,
      quizzes: results,
      stats: stats
    });
  });
});

// Get lecturer's assigned modules
app.get('/api/v2/lecturer/my-modules', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;

  const sql = `
        SELECT 
            lm.id,
            lm.lecturer_id,
            lm.module_id,
            lm.assigned_at,
            lm.is_primary,
            lm.is_active,
            m.module_code,
            m.module_name,
            m.description as module_description,
            m.credits,
            m.semester,
            m.year_level,
            m.faculty_id,
            f.full_name as faculty_name
        FROM lecturer_modules lm
        INNER JOIN modules m ON lm.module_id = m.id
        LEFT JOIN faculty f ON m.faculty_id = f.id
        WHERE lm.lecturer_id = ? AND lm.is_active = 1
        ORDER BY m.module_name ASC
    `;

  db.query(sql, [lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching lecturer modules:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    res.json({
      success: true,
      modules: results
    });
  });
});

// Get single quiz by ID
app.get('/api/v2/lecturer/quiz/:quizId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  const sql = `
        SELECT 
            q.*,
            lm.module_id,
            m.module_name,
            m.module_code,
            (SELECT COUNT(*) FROM questions WHERE quiz_id = q.id) as questions_count,
            (SELECT COUNT(DISTINCT student_id) FROM quiz_attempts WHERE quiz_id = q.id) as total_attempts,
            (SELECT AVG(total_score) FROM quiz_attempts WHERE quiz_id = q.id) as average_score
        FROM quizzes q
        LEFT JOIN lecturer_modules lm ON q.lecturer_module_id = lm.id
        LEFT JOIN modules m ON lm.module_id = m.id
        WHERE q.id = ? AND q.created_by = ?
    `;

  db.query(sql, [quizId, lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (results.length === 0) {
      return res.status(404).json({ success: false, message: "Quiz not found" });
    }

    res.json({
      success: true,
      quiz: results[0]
    });
  });
});

// Get questions for a quiz
app.get('/api/v2/lecturer/quiz/:quizId/questions', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // First verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({ success: false, message: "Unauthorized access to quiz" });
    }

    const questionsSql = `
            SELECT 
                id,
                quiz_id,
                question_text,
                option_a,
                option_b,
                option_c,
                option_d,
                correct_option,
                points,
                created_at,
                updated_at
            FROM questions 
            WHERE quiz_id = ?
            ORDER BY id ASC
        `;

    db.query(questionsSql, [quizId], (err, questions) => {
      if (err) {
        console.error("Error fetching questions:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      res.json({
        success: true,
        questions: questions
      });
    });
  });
});

// Create new quiz
app.post('/api/v2/lecturer/create-quiz', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const {
    title,
    description,
    time_limit,
    lecturer_module_id,
    status,
    max_attempts,
    pass_score,
    questions
  } = req.body;

  // Validate required fields
  if (!title || !time_limit || !lecturer_module_id) {
    return res.status(400).json({
      success: false,
      message: "Missing required fields"
    });
  }

  if (!questions || questions.length === 0) {
    return res.status(400).json({
      success: false,
      message: "At least one question is required"
    });
  }

  // Verify module belongs to lecturer
  const verifyModuleSql = `SELECT id FROM lecturer_modules WHERE id = ? AND lecturer_id = ?`;

  db.query(verifyModuleSql, [lecturer_module_id, lecturerId], (err, moduleResults) => {
    if (err) {
      console.error("Error verifying module:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (moduleResults.length === 0) {
      return res.status(400).json({
        success: false,
        message: "Invalid module selection"
      });
    }

    // Insert quiz
    const insertQuizSql = `
            INSERT INTO quizzes (
                title, 
                description, 
                time_limit, 
                lecturer_module_id, 
                created_by, 
                status,
                max_attempts,
                pass_score,
                created_at,
                updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
        `;

    db.query(
      insertQuizSql,
      [title, description || null, time_limit, lecturer_module_id, lecturerId, status || 'draft', max_attempts || 1, pass_score || 50],
      (err, quizResult) => {
        if (err) {
          console.error("Error creating quiz:", err);
          return res.status(500).json({
            success: false,
            message: "Database error: " + err.message
          });
        }

        const quizId = quizResult.insertId;

        // Insert questions
        let questionsInserted = 0;
        let hasError = false;

        questions.forEach((question) => {
          const insertQuestionSql = `
                        INSERT INTO questions (
                            quiz_id,
                            question_text,
                            option_a,
                            option_b,
                            option_c,
                            option_d,
                            correct_option,
                            points,
                            created_at,
                            updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
                    `;

          db.query(
            insertQuestionSql,
            [
              quizId,
              question.question_text,
              question.option_a,
              question.option_b,
              question.option_c || null,
              question.option_d || null,
              question.correct_option,
              question.points || 1
            ],
            (err, result) => {
              if (err) {
                console.error("Error inserting question:", err);
                hasError = true;
              }

              questionsInserted++;

              if (questionsInserted === questions.length) {
                if (hasError) {
                  return res.status(500).json({
                    success: false,
                    message: "Error inserting some questions"
                  });
                }

                res.json({
                  success: true,
                  message: "Quiz created successfully",
                  quizId: quizId
                });
              }
            }
          );
        });
      }
    );
  });
});

// Update quiz
app.put('/api/v2/lecturer/update-quiz/:quizId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;
  const {
    title,
    description,
    time_limit,
    lecturer_module_id,
    status,
    max_attempts,
    pass_score,
    questions
  } = req.body;

  // Validate required fields
  if (!title || !time_limit || !lecturer_module_id) {
    return res.status(400).json({
      success: false,
      message: "Missing required fields"
    });
  }

  if (!questions || questions.length === 0) {
    return res.status(400).json({
      success: false,
      message: "At least one question is required"
    });
  }

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({ success: false, message: "Unauthorized access to quiz" });
    }

    // Verify module belongs to lecturer
    const verifyModuleSql = `SELECT id FROM lecturer_modules WHERE id = ? AND lecturer_id = ?`;

    db.query(verifyModuleSql, [lecturer_module_id, lecturerId], (err, moduleResults) => {
      if (err) {
        console.error("Error verifying module:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      if (moduleResults.length === 0) {
        return res.status(400).json({
          success: false,
          message: "Invalid module selection"
        });
      }

      // Update quiz
      const updateQuizSql = `
                UPDATE quizzes 
                SET 
                    title = ?,
                    description = ?,
                    time_limit = ?,
                    lecturer_module_id = ?,
                    status = ?,
                    max_attempts = ?,
                    pass_score = ?,
                    updated_at = NOW()
                WHERE id = ? AND created_by = ?
            `;

      db.query(
        updateQuizSql,
        [title, description || null, time_limit, lecturer_module_id, status, max_attempts, pass_score, quizId, lecturerId],
        (err, updateResult) => {
          if (err) {
            console.error("Error updating quiz:", err);
            return res.status(500).json({ success: false, message: "Database error" });
          }

          // Delete existing questions
          const deleteQuestionsSql = `DELETE FROM questions WHERE quiz_id = ?`;
          db.query(deleteQuestionsSql, [quizId], (err, deleteResult) => {
            if (err) {
              console.error("Error deleting questions:", err);
              return res.status(500).json({ success: false, message: "Database error" });
            }

            // Insert new questions
            let questionsInserted = 0;
            let hasError = false;

            questions.forEach((question) => {
              const insertQuestionSql = `
                                INSERT INTO questions (
                                    quiz_id,
                                    question_text,
                                    option_a,
                                    option_b,
                                    option_c,
                                    option_d,
                                    correct_option,
                                    points,
                                    created_at,
                                    updated_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
                            `;

              db.query(
                insertQuestionSql,
                [
                  quizId,
                  question.question_text,
                  question.option_a,
                  question.option_b,
                  question.option_c || null,
                  question.option_d || null,
                  question.correct_option,
                  question.points || 1
                ],
                (err, result) => {
                  if (err) {
                    console.error("Error inserting question:", err);
                    hasError = true;
                  }

                  questionsInserted++;

                  if (questionsInserted === questions.length) {
                    if (hasError) {
                      return res.status(500).json({
                        success: false,
                        message: "Error inserting some questions"
                      });
                    }

                    res.json({
                      success: true,
                      message: "Quiz updated successfully"
                    });
                  }
                }
              );
            });
          });
        }
      );
    });
  });
});

// Delete quiz
app.delete('/api/v2/lecturer/delete-quiz/:quizId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({ success: false, message: "Unauthorized access to quiz" });
    }

    // First delete student answers (due to foreign key constraints)
    const deleteAnswersSql = `
            DELETE sa FROM student_answers sa
            INNER JOIN questions q ON sa.question_id = q.id
            WHERE q.quiz_id = ?
        `;

    db.query(deleteAnswersSql, [quizId], (err, result) => {
      if (err) {
        console.error("Error deleting student answers:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      // Delete quiz attempts
      const deleteAttemptsSql = `DELETE FROM quiz_attempts WHERE quiz_id = ?`;
      db.query(deleteAttemptsSql, [quizId], (err, result) => {
        if (err) {
          console.error("Error deleting quiz attempts:", err);
          return res.status(500).json({ success: false, message: "Database error" });
        }

        // Delete questions
        const deleteQuestionsSql = `DELETE FROM questions WHERE quiz_id = ?`;
        db.query(deleteQuestionsSql, [quizId], (err, result) => {
          if (err) {
            console.error("Error deleting questions:", err);
            return res.status(500).json({ success: false, message: "Database error" });
          }

          // Finally delete quiz
          const deleteSql = `DELETE FROM quizzes WHERE id = ? AND created_by = ?`;
          db.query(deleteSql, [quizId, lecturerId], (err, result) => {
            if (err) {
              console.error("Error deleting quiz:", err);
              return res.status(500).json({ success: false, message: "Database error" });
            }

            res.json({
              success: true,
              message: "Quiz deleted successfully"
            });
          });
        });
      });
    });
  });
});

// Update quiz status (publish, archive, draft)
app.patch('/api/v2/lecturer/quiz/:quizId/status', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;
  const { status } = req.body;

  if (!status || !['draft', 'published', 'archived'].includes(status)) {
    return res.status(400).json({ success: false, message: "Invalid status" });
  }

  // Check if quiz has questions before publishing
  if (status === 'published') {
    const checkQuestionsSql = `SELECT COUNT(*) as count FROM questions WHERE quiz_id = ?`;

    db.query(checkQuestionsSql, [quizId], (err, result) => {
      if (err) {
        console.error("Error checking questions:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      if (result[0].count === 0) {
        return res.status(400).json({
          success: false,
          message: "Cannot publish quiz with no questions"
        });
      }

      updateStatus();
    });
  } else {
    updateStatus();
  }

  function updateStatus() {
    const sql = `
            UPDATE quizzes 
            SET status = ?, updated_at = NOW()
            WHERE id = ? AND created_by = ?
        `;

    db.query(sql, [status, quizId, lecturerId], (err, result) => {
      if (err) {
        console.error("Error updating quiz status:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      if (result.affectedRows === 0) {
        return res.status(404).json({ success: false, message: "Quiz not found" });
      }

      res.json({
        success: true,
        message: `Quiz ${status === 'published' ? 'published' : 'updated'} successfully`
      });
    });
  }
});

// Duplicate quiz
app.post('/api/v2/lecturer/duplicate-quiz/:quizId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // Get original quiz
  const getQuizSql = `
        SELECT * FROM quizzes WHERE id = ? AND created_by = ?
    `;

  db.query(getQuizSql, [quizId, lecturerId], (err, quizResults) => {
    if (err) {
      console.error("Error fetching original quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (quizResults.length === 0) {
      return res.status(404).json({ success: false, message: "Quiz not found" });
    }

    const originalQuiz = quizResults[0];

    // Get original questions
    const getQuestionsSql = `
            SELECT * FROM questions WHERE quiz_id = ?
        `;

    db.query(getQuestionsSql, [quizId], (err, questionsResults) => {
      if (err) {
        console.error("Error fetching original questions:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      // Insert duplicated quiz
      const insertQuizSql = `
                INSERT INTO quizzes (
                    title, 
                    description, 
                    time_limit, 
                    lecturer_module_id, 
                    created_by, 
                    status,
                    max_attempts,
                    pass_score,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
            `;

      const newTitle = `${originalQuiz.title} (Copy)`;

      db.query(
        insertQuizSql,
        [
          newTitle,
          originalQuiz.description,
          originalQuiz.time_limit,
          originalQuiz.lecturer_module_id,
          lecturerId,
          'draft',
          originalQuiz.max_attempts,
          originalQuiz.pass_score
        ],
        (err, quizResult) => {
          if (err) {
            console.error("Error creating duplicated quiz:", err);
            return res.status(500).json({ success: false, message: "Database error" });
          }

          const newQuizId = quizResult.insertId;

          // Insert duplicated questions
          let questionsInserted = 0;
          let hasError = false;

          if (questionsResults.length === 0) {
            return res.json({
              success: true,
              message: "Quiz duplicated successfully",
              newQuizId: newQuizId
            });
          }

          questionsResults.forEach((question) => {
            const insertQuestionSql = `
                            INSERT INTO questions (
                                quiz_id,
                                question_text,
                                option_a,
                                option_b,
                                option_c,
                                option_d,
                                correct_option,
                                points,
                                created_at,
                                updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
                        `;

            db.query(
              insertQuestionSql,
              [
                newQuizId,
                question.question_text,
                question.option_a,
                question.option_b,
                question.option_c,
                question.option_d,
                question.correct_option,
                question.points
              ],
              (err, result) => {
                if (err) {
                  console.error("Error inserting duplicated question:", err);
                  hasError = true;
                }

                questionsInserted++;

                if (questionsInserted === questionsResults.length) {
                  if (hasError) {
                    return res.status(500).json({
                      success: false,
                      message: "Error duplicating some questions"
                    });
                  }

                  res.json({
                    success: true,
                    message: "Quiz duplicated successfully",
                    newQuizId: newQuizId
                  });
                }
              }
            );
          });
        }
      );
    });
  });
});

// Get quiz statistics
app.get('/api/v2/lecturer/quiz/:quizId/stats', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({ success: false, message: "Unauthorized access to quiz" });
    }

    // Get overall statistics
    const statsSql = `
            SELECT 
                COUNT(DISTINCT qa.student_id) as total_students_attempted,
                COUNT(qa.id) as total_attempts,
                AVG(qa.total_score) as average_score,
                MAX(qa.total_score) as highest_score,
                MIN(qa.total_score) as lowest_score,
                SUM(CASE WHEN qa.passed = 1 THEN 1 ELSE 0 END) as passed_count,
                SUM(CASE WHEN qa.passed = 0 AND qa.status = 'completed' THEN 1 ELSE 0 END) as failed_count,
                AVG(TIMESTAMPDIFF(MINUTE, qa.started_at, qa.completed_at)) as average_time_taken
            FROM quiz_attempts qa
            WHERE qa.quiz_id = ? AND qa.status = 'completed'
        `;

    db.query(statsSql, [quizId], (err, statsResults) => {
      if (err) {
        console.error("Error fetching quiz stats:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      // Get question-wise statistics
      const questionStatsSql = `
                SELECT 
                    q.id as question_id,
                    q.question_text,
                    q.points,
                    COUNT(sa.id) as times_answered,
                    AVG(CASE WHEN sa.is_correct = 1 THEN 1 ELSE 0 END) * 100 as correct_percentage,
                    SUM(CASE WHEN sa.selected_option = 'A' THEN 1 ELSE 0 END) as option_a_count,
                    SUM(CASE WHEN sa.selected_option = 'B' THEN 1 ELSE 0 END) as option_b_count,
                    SUM(CASE WHEN sa.selected_option = 'C' THEN 1 ELSE 0 END) as option_c_count,
                    SUM(CASE WHEN sa.selected_option = 'D' THEN 1 ELSE 0 END) as option_d_count
                FROM questions q
                LEFT JOIN student_answers sa ON q.id = sa.question_id
                WHERE q.quiz_id = ?
                GROUP BY q.id, q.question_text, q.points
                ORDER BY q.id ASC
            `;

      db.query(questionStatsSql, [quizId], (err, questionStats) => {
        if (err) {
          console.error("Error fetching question stats:", err);
          return res.status(500).json({ success: false, message: "Database error" });
        }

        res.json({
          success: true,
          overall_stats: statsResults[0],
          question_stats: questionStats
        });
      });
    });
  });
});

// Get student attempts for a quiz
app.get('/api/v2/lecturer/quiz/:quizId/attempts', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({ success: false, message: "Unauthorized access to quiz" });
    }

    const attemptsSql = `
            SELECT 
                qa.id as attempt_id,
                qa.student_id,
                u.full_name as student_name,
                s.registration_number,
                s.year_of_study,
                qa.attempt_number,
                qa.started_at,
                qa.completed_at,
                qa.total_score,
                qa.passed,
                qa.status,
                TIMESTAMPDIFF(MINUTE, qa.started_at, qa.completed_at) as time_taken,
                (SELECT COUNT(*) FROM student_answers WHERE attempt_id = qa.id) as questions_answered
            FROM quiz_attempts qa
            INNER JOIN users u ON qa.student_id = u.id
            LEFT JOIN students s ON qa.student_id = s.user_id
            WHERE qa.quiz_id = ?
            ORDER BY qa.completed_at DESC
        `;

    db.query(attemptsSql, [quizId], (err, attempts) => {
      if (err) {
        console.error("Error fetching attempts:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      res.json({
        success: true,
        attempts: attempts
      });
    });
  });
});

// Get detailed student answers for a specific attempt
app.get('/api/v2/lecturer/attempt/:attemptId/details', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const attemptId = req.params.attemptId;

  // Verify lecturer has access to this attempt through quiz ownership
  const verifySql = `
        SELECT qa.id 
        FROM quiz_attempts qa
        INNER JOIN quizzes q ON qa.quiz_id = q.id
        WHERE qa.id = ? AND q.created_by = ?
    `;

  db.query(verifySql, [attemptId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying attempt:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({ success: false, message: "Unauthorized access" });
    }

    const detailsSql = `
            SELECT 
                sa.id as answer_id,
                sa.question_id,
                q.question_text,
                q.option_a,
                q.option_b,
                q.option_c,
                q.option_d,
                q.correct_option,
                q.points as max_points,
                sa.selected_option,
                sa.is_correct,
                sa.score,
                sa.answered_at
            FROM student_answers sa
            INNER JOIN questions q ON sa.question_id = q.id
            WHERE sa.attempt_id = ?
            ORDER BY q.id ASC
        `;

    db.query(detailsSql, [attemptId], (err, answers) => {
      if (err) {
        console.error("Error fetching answer details:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      res.json({
        success: true,
        answers: answers
      });
    });
  });
});

// Export quiz results as CSV
app.get('/api/v2/lecturer/quiz/:quizId/export-results', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({ success: false, message: "Unauthorized access" });
    }

    const exportSql = `
            SELECT 
                u.full_name as Student_Name,
                s.registration_number as Registration_Number,
                s.year_of_study as Year_of_Study,
                qa.attempt_number as Attempt_Number,
                qa.started_at as Start_Time,
                qa.completed_at as Completion_Time,
                TIMESTAMPDIFF(MINUTE, qa.started_at, qa.completed_at) as Time_Taken_Minutes,
                qa.total_score as Total_Score,
                qa.passed as Passed,
                (SELECT COUNT(*) FROM student_answers WHERE attempt_id = qa.id) as Questions_Answered
            FROM quiz_attempts qa
            INNER JOIN users u ON qa.student_id = u.id
            LEFT JOIN students s ON qa.student_id = s.user_id
            WHERE qa.quiz_id = ? AND qa.status = 'completed'
            ORDER BY qa.completed_at DESC
        `;

    db.query(exportSql, [quizId], (err, results) => {
      if (err) {
        console.error("Error exporting results:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      // Convert to CSV
      const csvRows = [];

      // Get headers
      const headers = Object.keys(results[0] || {});
      csvRows.push(headers.join(','));

      // Add data rows
      for (const row of results) {
        const values = headers.map(header => {
          const val = row[header];
          return typeof val === 'string' && val.includes(',') ? `"${val}"` : val;
        });
        csvRows.push(values.join(','));
      }

      const csvString = csvRows.join('\n');

      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename=quiz_${quizId}_results.csv`);
      res.send(csvString);
    });
  });
});

// ==================== LECTURER STUDENT RESULTS API ENDPOINTS ====================

// Get quiz details for lecturer
app.get('/api/v2/lecturer/quiz/:quizId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // console.log(`Fetching quiz ${quizId} for lecturer ${lecturerId}`);

  const sql = `
        SELECT 
            q.id,
            q.title,
            q.description,
            q.time_limit,
            q.lecturer_module_id,
            q.created_by,
            q.status,
            q.max_attempts,
            q.pass_score,
            DATE_FORMAT(q.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
            DATE_FORMAT(q.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at,
            lm.module_id,
            m.module_name,
            m.module_code,
            (SELECT COUNT(*) FROM questions WHERE quiz_id = q.id) as questions_count,
            (SELECT COUNT(DISTINCT student_id) FROM quiz_attempts WHERE quiz_id = q.id) as total_students_attempted
        FROM quizzes q
        LEFT JOIN lecturer_modules lm ON q.lecturer_module_id = lm.id
        LEFT JOIN modules m ON lm.module_id = m.id
        WHERE q.id = ? AND q.created_by = ?
    `;

  db.query(sql, [quizId, lecturerId], (err, results) => {
    if (err) {
      console.error("Error fetching quiz:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Quiz not found or unauthorized"
      });
    }

    // console.log("Quiz found:", results[0]);

    res.json({
      success: true,
      quiz: results[0]
    });
  });
});

// Get all student attempts for a quiz (for lecturer view)
app.get('/api/v2/lecturer/quiz/:quizId/attempts', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // console.log(`Fetching attempts for quiz ${quizId} by lecturer ${lecturerId}`);

  // First verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Unauthorized access to quiz"
      });
    }

    // Get all attempts with student details
    const attemptsSql = `
            SELECT 
                qa.id as attempt_id,
                qa.student_id,
                u.full_name as student_name,
                s.registration_number,
                s.year_of_study,
                qa.attempt_number,
                DATE_FORMAT(qa.started_at, '%Y-%m-%d %H:%i:%s') as started_at,
                DATE_FORMAT(qa.completed_at, '%Y-%m-%d %H:%i:%s') as completed_at,
                qa.total_score,
                qa.passed,
                qa.status,
                TIMESTAMPDIFF(MINUTE, qa.started_at, qa.completed_at) as time_taken,
                (SELECT COUNT(*) FROM student_answers WHERE attempt_id = qa.id) as questions_answered,
                (SELECT SUM(score) FROM student_answers WHERE attempt_id = qa.id) as calculated_score
            FROM quiz_attempts qa
            INNER JOIN users u ON qa.student_id = u.id
            LEFT JOIN students s ON qa.student_id = s.user_id
            WHERE qa.quiz_id = ? AND qa.status = 'completed'
            ORDER BY qa.completed_at DESC
        `;

    db.query(attemptsSql, [quizId], (err, attempts) => {
      if (err) {
        console.error("Error fetching attempts:", err);
        return res.status(500).json({
          success: false,
          message: "Database error",
          error: err.message
        });
      }

      // console.log(`Found ${attempts.length} attempts`);

      // If total_score is null, use calculated_score
      const formattedAttempts = attempts.map(attempt => ({
        ...attempt,
        total_score: attempt.total_score || attempt.calculated_score || 0
      }));

      res.json({
        success: true,
        attempts: formattedAttempts
      });
    });
  });
});

// Get quiz statistics
app.get('/api/v2/lecturer/quiz/:quizId/stats', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // console.log(`Fetching stats for quiz ${quizId}`);

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Unauthorized access to quiz"
      });
    }

    // Get overall statistics
    const statsSql = `
            SELECT 
                COUNT(DISTINCT qa.student_id) as total_students_attempted,
                COUNT(qa.id) as total_attempts,
                ROUND(AVG(qa.total_score), 2) as average_score,
                MAX(qa.total_score) as highest_score,
                MIN(qa.total_score) as lowest_score,
                SUM(CASE WHEN qa.passed = 1 THEN 1 ELSE 0 END) as passed_count,
                SUM(CASE WHEN qa.passed = 0 AND qa.status = 'completed' THEN 1 ELSE 0 END) as failed_count,
                ROUND(AVG(TIMESTAMPDIFF(MINUTE, qa.started_at, qa.completed_at)), 2) as average_time_taken
            FROM quiz_attempts qa
            WHERE qa.quiz_id = ? AND qa.status = 'completed'
        `;

    db.query(statsSql, [quizId], (err, statsResults) => {
      if (err) {
        console.error("Error fetching quiz stats:", err);
        return res.status(500).json({
          success: false,
          message: "Database error",
          error: err.message
        });
      }

      // Get question-wise statistics
      const questionStatsSql = `
                SELECT 
                    q.id as question_id,
                    q.question_text,
                    q.points,
                    COUNT(sa.id) as times_answered,
                    ROUND(AVG(CASE WHEN sa.is_correct = 1 THEN 1 ELSE 0 END) * 100, 2) as correct_percentage,
                    SUM(CASE WHEN sa.selected_option = 'A' THEN 1 ELSE 0 END) as option_a_count,
                    SUM(CASE WHEN sa.selected_option = 'B' THEN 1 ELSE 0 END) as option_b_count,
                    SUM(CASE WHEN sa.selected_option = 'C' THEN 1 ELSE 0 END) as option_c_count,
                    SUM(CASE WHEN sa.selected_option = 'D' THEN 1 ELSE 0 END) as option_d_count
                FROM questions q
                LEFT JOIN student_answers sa ON q.id = sa.question_id
                WHERE q.quiz_id = ?
                GROUP BY q.id, q.question_text, q.points
                ORDER BY q.id ASC
            `;

      db.query(questionStatsSql, [quizId], (err, questionStats) => {
        if (err) {
          console.error("Error fetching question stats:", err);
          return res.status(500).json({
            success: false,
            message: "Database error",
            error: err.message
          });
        }

        res.json({
          success: true,
          overall_stats: statsResults[0] || {
            total_students_attempted: 0,
            total_attempts: 0,
            average_score: 0,
            highest_score: 0,
            lowest_score: 0,
            passed_count: 0,
            failed_count: 0,
            average_time_taken: 0
          },
          question_stats: questionStats || []
        });
      });
    });
  });
});

// Get detailed student answers for a specific attempt
app.get('/api/v2/lecturer/attempt/:attemptId/details', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const attemptId = req.params.attemptId;

  // console.log(`Fetching details for attempt ${attemptId}`);

  // First get the attempt and verify lecturer has access through quiz ownership
  const verifySql = `
        SELECT qa.*, q.pass_score, q.title as quiz_title
        FROM quiz_attempts qa
        INNER JOIN quizzes q ON qa.quiz_id = q.id
        WHERE qa.id = ? AND q.created_by = ?
    `;

  db.query(verifySql, [attemptId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying attempt:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Unauthorized access to attempt"
      });
    }

    const attempt = verifyResult[0];

    // Get student details
    const studentSql = `
            SELECT 
                u.full_name as student_name,
                u.email,
                s.registration_number,
                s.year_of_study,
                s.department
            FROM users u
            LEFT JOIN students s ON u.id = s.user_id
            WHERE u.id = ?
        `;

    db.query(studentSql, [attempt.student_id], (err, studentResult) => {
      if (err) {
        console.error("Error fetching student details:", err);
        return res.status(500).json({
          success: false,
          message: "Database error",
          error: err.message
        });
      }

      // Get detailed answers for this attempt
      const detailsSql = `
                SELECT 
                    sa.id as answer_id,
                    sa.question_id,
                    sa.selected_option,
                    sa.is_correct,
                    sa.score,
                    DATE_FORMAT(sa.answered_at, '%Y-%m-%d %H:%i:%s') as answered_at,
                    q.question_text,
                    q.option_a,
                    q.option_b,
                    q.option_c,
                    q.option_d,
                    q.correct_option,
                    q.points as max_points
                FROM student_answers sa
                INNER JOIN questions q ON sa.question_id = q.id
                WHERE sa.attempt_id = ?
                ORDER BY q.id ASC
            `;

      db.query(detailsSql, [attemptId], (err, answers) => {
        if (err) {
          console.error("Error fetching answer details:", err);
          return res.status(500).json({
            success: false,
            message: "Database error",
            error: err.message
          });
        }

        // Get total questions count
        const totalQuestionsSql = `
                    SELECT COUNT(*) as total FROM questions WHERE quiz_id = ?
                `;

        db.query(totalQuestionsSql, [attempt.quiz_id], (err, totalResult) => {
          if (err) {
            console.error("Error counting questions:", err);
            return res.status(500).json({
              success: false,
              message: "Database error",
              error: err.message
            });
          }

          const totalQuestions = totalResult[0].total;

          res.json({
            success: true,
            attempt: {
              id: attempt.id,
              attempt_number: attempt.attempt_number,
              started_at: attempt.started_at,
              completed_at: attempt.completed_at,
              total_score: attempt.total_score,
              passed: attempt.passed,
              status: attempt.status,
              time_taken: attempt.completed_at ?
                Math.round((new Date(attempt.completed_at) - new Date(attempt.started_at)) / (1000 * 60)) : null
            },
            student: studentResult[0] || {
              student_name: "Unknown",
              registration_number: "N/A"
            },
            quiz: {
              id: attempt.quiz_id,
              title: attempt.quiz_title,
              pass_score: attempt.pass_score
            },
            answers: answers || [],
            statistics: {
              total_questions: totalQuestions,
              answered: answers.length,
              correct: answers.filter(a => a.is_correct).length,
              wrong: answers.filter(a => !a.is_correct).length,
              total_score: attempt.total_score || 0
            }
          });
        });
      });
    });
  });
});

// Export quiz results as CSV
app.get('/api/v2/lecturer/quiz/:quizId/export-results', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // console.log(`Exporting results for quiz ${quizId}`);

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id, title FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Unauthorized access"
      });
    }

    const quiz = verifyResult[0];

    // Get all completed attempts with details
    const exportSql = `
            SELECT 
                u.full_name as Student_Name,
                s.registration_number as Registration_Number,
                s.year_of_study as Year_of_Study,
                qa.attempt_number as Attempt_Number,
                DATE_FORMAT(qa.started_at, '%Y-%m-%d %H:%i:%s') as Start_Time,
                DATE_FORMAT(qa.completed_at, '%Y-%m-%d %H:%i:%s') as Completion_Time,
                TIMESTAMPDIFF(MINUTE, qa.started_at, qa.completed_at) as Time_Taken_Minutes,
                qa.total_score as Total_Score,
                qa.passed as Passed,
                (SELECT COUNT(*) FROM student_answers WHERE attempt_id = qa.id) as Questions_Answered,
                (SELECT SUM(score) FROM student_answers WHERE attempt_id = qa.id) as Calculated_Score
            FROM quiz_attempts qa
            INNER JOIN users u ON qa.student_id = u.id
            LEFT JOIN students s ON qa.student_id = s.user_id
            WHERE qa.quiz_id = ? AND qa.status = 'completed'
            ORDER BY qa.completed_at DESC
        `;

    db.query(exportSql, [quizId], (err, results) => {
      if (err) {
        console.error("Error exporting results:", err);
        return res.status(500).json({
          success: false,
          message: "Database error",
          error: err.message
        });
      }

      if (results.length === 0) {
        return res.status(404).json({
          success: false,
          message: "No results to export"
        });
      }

      // Format results
      const formattedResults = results.map(row => ({
        ...row,
        Passed: row.Passed ? 'Yes' : 'No',
        Total_Score: row.Total_Score || row.Calculated_Score || 0
      }));

      // Convert to CSV
      const csvRows = [];

      // Get headers
      const headers = Object.keys(formattedResults[0] || {});
      csvRows.push(headers.join(','));

      // Add data rows
      for (const row of formattedResults) {
        const values = headers.map(header => {
          const val = row[header];
          // Handle values that might contain commas
          if (typeof val === 'string' && val.includes(',')) {
            return `"${val}"`;
          }
          return val;
        });
        csvRows.push(values.join(','));
      }

      const csvString = csvRows.join('\n');

      // Set response headers for CSV download
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="${quiz.title.replace(/[^a-z0-9]/gi, '_')}_results.csv"`);
      res.setHeader('Content-Length', Buffer.byteLength(csvString));

      res.send(csvString);
    });
  });
});

// Get question-wise analysis for a quiz
app.get('/api/v2/lecturer/quiz/:quizId/question-analysis', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Unauthorized access"
      });
    }

    // Get detailed question analysis
    const analysisSql = `
            SELECT 
                q.id,
                q.question_text,
                q.points,
                COUNT(DISTINCT sa.id) as total_answers,
                SUM(CASE WHEN sa.is_correct = 1 THEN 1 ELSE 0 END) as correct_count,
                SUM(CASE WHEN sa.is_correct = 0 AND sa.selected_option IS NOT NULL THEN 1 ELSE 0 END) as incorrect_count,
                COUNT(DISTINCT CASE WHEN sa.selected_option IS NULL THEN sa.id END) as unanswered_count,
                ROUND(AVG(CASE WHEN sa.is_correct = 1 THEN 1 ELSE 0 END) * 100, 2) as correct_percentage,
                GROUP_CONCAT(DISTINCT CONCAT(sa.selected_option, ':', COUNT(sa.selected_option)) SEPARATOR '|') as option_distribution
            FROM questions q
            LEFT JOIN student_answers sa ON q.id = sa.question_id
            WHERE q.quiz_id = ?
            GROUP BY q.id, q.question_text, q.points
            ORDER BY q.id ASC
        `;

    db.query(analysisSql, [quizId], (err, analysis) => {
      if (err) {
        console.error("Error fetching question analysis:", err);
        return res.status(500).json({
          success: false,
          message: "Database error",
          error: err.message
        });
      }

      res.json({
        success: true,
        analysis: analysis || []
      });
    });
  });
});

// Get student performance summary for a quiz
app.get('/api/v2/lecturer/quiz/:quizId/student-summary', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'lecturer') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const lecturerId = req.session.user.id;
  const quizId = req.params.quizId;

  // Verify quiz belongs to lecturer
  const verifySql = `SELECT id FROM quizzes WHERE id = ? AND created_by = ?`;

  db.query(verifySql, [quizId, lecturerId], (err, verifyResult) => {
    if (err) {
      console.error("Error verifying quiz:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (verifyResult.length === 0) {
      return res.status(403).json({
        success: false,
        message: "Unauthorized access"
      });
    }

    // Get student performance summary
    const summarySql = `
            SELECT 
                s.student_id,
                u.full_name as student_name,
                s.registration_number,
                COUNT(qa.id) as total_attempts,
                MAX(qa.total_score) as best_score,
                MIN(qa.total_score) as worst_score,
                ROUND(AVG(qa.total_score), 2) as average_score,
                MAX(CASE WHEN qa.passed = 1 THEN 1 ELSE 0 END) as has_passed,
                MIN(qa.completed_at) as first_attempt,
                MAX(qa.completed_at) as last_attempt
            FROM quiz_attempts qa
            INNER JOIN users u ON qa.student_id = u.id
            LEFT JOIN students s ON qa.student_id = s.user_id
            WHERE qa.quiz_id = ? AND qa.status = 'completed'
            GROUP BY s.student_id, u.full_name, s.registration_number
            ORDER BY average_score DESC
        `;

    db.query(summarySql, [quizId], (err, summary) => {
      if (err) {
        console.error("Error fetching student summary:", err);
        return res.status(500).json({
          success: false,
          message: "Database error",
          error: err.message
        });
      }

      res.json({
        success: true,
        student_summary: summary || []
      });
    });
  });
});

// ==================== STUDENT QUIZ DASHBOARD API ENDPOINTS (FIXED) ====================

// Get student's enrolled modules - FIXED
app.get('/api/v2/student/my-modules', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const studentId = req.session.user.id;
  // console.log("Fetching modules for student:", studentId);

  const sql = `
        SELECT 
            sm.id,
            sm.student_id,
            sm.module_id,
            sm.status as enrollment_status,
            DATE_FORMAT(sm.enrollment_date, '%Y-%m-%d') as enrollment_date,
            m.module_code,
            m.module_name,
            m.description as module_description,
            m.credits,
            m.semester,
            m.year_level,
            m.faculty_id
        FROM student_modules sm
        INNER JOIN modules m ON sm.module_id = m.id
        WHERE sm.student_id = ? AND sm.status = 'enrolled'
        ORDER BY m.module_name ASC
    `;

  db.query(sql, [studentId], (err, results) => {
    if (err) {
      console.error("Error fetching student modules:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    // console.log("Found modules:", results.length);

    res.json({
      success: true,
      modules: results
    });
  });
});

// Get available and completed quizzes for student - FIXED with correct table relationships
app.post('/api/v2/student/available-quizzes', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const studentId = req.session.user.id;
  const { module_ids } = req.body;

  // console.log("Fetching quizzes for student:", studentId);
  // console.log("Module IDs from student_modules:", module_ids);

  if (!module_ids || module_ids.length === 0) {
    // console.log("No modules found for student");
    return res.json({
      success: true,
      available_quizzes: [],
      completed_quizzes: []
    });
  }

  // Create placeholders for IN clause
  const placeholders = module_ids.map(() => '?').join(',');

  // Get all published quizzes for student's modules
  // This joins: quizzes -> lecturer_modules -> modules -> student_modules
  const sql = `
        SELECT 
            q.id,
            q.title,
            q.description,
            q.time_limit,
            q.lecturer_module_id,
            q.created_by,
            q.status,
            q.max_attempts,
            q.pass_score,
            DATE_FORMAT(q.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
            DATE_FORMAT(q.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at,
            lm.module_id,
            m.module_name,
            m.module_code,
            (SELECT COUNT(*) FROM questions WHERE quiz_id = q.id) as questions_count,
            (SELECT COUNT(*) FROM quiz_attempts WHERE quiz_id = q.id AND student_id = ?) as attempts_made,
            (SELECT MAX(attempt_number) FROM quiz_attempts WHERE quiz_id = q.id AND student_id = ?) as last_attempt_number,
            (SELECT status FROM quiz_attempts WHERE quiz_id = q.id AND student_id = ? ORDER BY started_at DESC LIMIT 1) as last_attempt_status,
            (SELECT total_score FROM quiz_attempts WHERE quiz_id = q.id AND student_id = ? AND status = 'completed' ORDER BY completed_at DESC LIMIT 1) as last_score,
            (SELECT DATE_FORMAT(completed_at, '%Y-%m-%d %H:%i:%s') FROM quiz_attempts WHERE quiz_id = q.id AND student_id = ? AND status = 'completed' ORDER BY completed_at DESC LIMIT 1) as completed_at
        FROM quizzes q
        INNER JOIN lecturer_modules lm ON q.lecturer_module_id = lm.id
        INNER JOIN modules m ON lm.module_id = m.id
        WHERE lm.module_id IN (${placeholders}) 
        AND q.status = 'published'
        ORDER BY q.created_at DESC
    `;

  // Parameters: [studentId (x5), ...module_ids]
  const params = [studentId, studentId, studentId, studentId, studentId, ...module_ids];

  // console.log("Executing quiz query...");
  // console.log("SQL:", sql);
  // console.log("Params:", params);

  db.query(sql, params, (err, results) => {
    if (err) {
      console.error("Error fetching quizzes:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    // console.log(`Found ${results.length} quizzes for student's modules`);
    // console.log("Quiz results:", JSON.stringify(results, null, 2));

    // Separate into available and completed
    const availableQuizzes = [];
    const completedQuizzes = [];

    results.forEach(quiz => {
      const attemptsMade = quiz.attempts_made || 0;
      const hasCompleted = quiz.last_attempt_status === 'completed';
      const hasReachedMaxAttempts = attemptsMade >= quiz.max_attempts;

      // console.log(`Quiz ${quiz.id} - ${quiz.title}:`);
      // console.log(`  - attempts_made: ${attemptsMade}`);
      // console.log(`  - max_attempts: ${quiz.max_attempts}`);
      // console.log(`  - last_attempt_status: ${quiz.last_attempt_status}`);
      // console.log(`  - hasCompleted: ${hasCompleted}`);
      // console.log(`  - hasReachedMaxAttempts: ${hasReachedMaxAttempts}`);

      if (hasCompleted || hasReachedMaxAttempts) {
        completedQuizzes.push(quiz);
        // console.log(`  -> Added to COMPLETED`);
      } else {
        availableQuizzes.push(quiz);
        // console.log(`  -> Added to AVAILABLE`);
      }
    });

    // console.log(`Final counts - Available: ${availableQuizzes.length}, Completed: ${completedQuizzes.length}`);

    res.json({
      success: true,
      available_quizzes: availableQuizzes,
      completed_quizzes: completedQuizzes
    });
  });
});

// Check if student can take a quiz - FIXED
app.get('/api/v2/student/can-take-quiz/:quizId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const studentId = req.session.user.id;
  const quizId = req.params.quizId;

  // console.log(`Checking eligibility for student ${studentId} to take quiz ${quizId}`);

  const sql = `
        SELECT 
            q.max_attempts,
            q.pass_score,
            q.status,
            q.time_limit,
            COUNT(DISTINCT qa.id) as attempts_made,
            MAX(CASE WHEN qa.status = 'completed' AND qa.passed = 1 THEN 1 ELSE 0 END) as has_passed,
            MAX(CASE WHEN qa.status = 'in_progress' THEN qa.id ELSE NULL END) as in_progress_attempt_id,
            MAX(CASE WHEN qa.status = 'in_progress' THEN qa.started_at ELSE NULL END) as in_progress_started_at
        FROM quizzes q
        LEFT JOIN quiz_attempts qa ON q.id = qa.quiz_id AND qa.student_id = ?
        WHERE q.id = ? AND q.status = 'published'
        GROUP BY q.id, q.max_attempts, q.pass_score, q.status, q.time_limit
    `;

  db.query(sql, [studentId, quizId], (err, results) => {
    if (err) {
      console.error("Error checking quiz eligibility:", err);
      return res.status(500).json({
        success: false,
        message: "Database error",
        error: err.message
      });
    }

    if (results.length === 0) {
      // console.log("Quiz not found or not published");
      return res.json({
        success: true,
        can_take: false,
        reason: "Quiz not found or not published"
      });
    }

    const quiz = results[0];
    // console.log("Quiz eligibility check:", quiz);

    let canTake = true;
    let reason = "";
    let inProgressAttemptId = null;

    if (quiz.has_passed) {
      canTake = false;
      reason = "You have already passed this quiz";
    } else if (quiz.attempts_made >= quiz.max_attempts) {
      canTake = false;
      reason = `You have reached the maximum number of attempts (${quiz.max_attempts})`;
    } else if (quiz.in_progress_attempt_id) {
      // Check if the in-progress attempt hasn't expired (within time limit)
      if (quiz.in_progress_started_at) {
        const startedAt = new Date(quiz.in_progress_started_at);
        const now = new Date();
        const elapsedMinutes = (now - startedAt) / (1000 * 60);

        // console.log(`In-progress attempt: started at ${startedAt}, elapsed ${elapsedMinutes} minutes, limit ${quiz.time_limit} minutes`);

        if (elapsedMinutes < quiz.time_limit) {
          canTake = true;
          reason = "resume";
          inProgressAttemptId = quiz.in_progress_attempt_id;
        } else {
          // Mark as abandoned if time expired
          // console.log("Time expired, marking attempt as abandoned");
          db.query(
            `UPDATE quiz_attempts SET status = 'abandoned' WHERE id = ?`,
            [quiz.in_progress_attempt_id],
            (err, result) => {
              if (err) console.error("Error updating abandoned attempt:", err);
            }
          );
          canTake = true;
          reason = "";
        }
      }
    }

    res.json({
      success: true,
      can_take: canTake,
      reason: reason,
      in_progress_attempt_id: inProgressAttemptId || quiz.in_progress_attempt_id,
      attempts_made: quiz.attempts_made,
      max_attempts: quiz.max_attempts,
      time_limit: quiz.time_limit
    });
  });
});

// Get quiz questions for taking - FIXED
app.get('/api/v2/student/quiz/:quizId/take', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const studentId = req.session.user.id;
  const quizId = req.params.quizId;

  // console.log(`Student ${studentId} taking quiz ${quizId}`);

  // Get quiz info first
  const quizSql = `
        SELECT 
            q.*,
            m.module_name,
            (SELECT COUNT(*) FROM questions WHERE quiz_id = q.id) as total_questions
        FROM quizzes q
        INNER JOIN lecturer_modules lm ON q.lecturer_module_id = lm.id
        INNER JOIN modules m ON lm.module_id = m.id
        WHERE q.id = ? AND q.status = 'published'
    `;

  db.query(quizSql, [quizId], (err, quizResults) => {
    if (err) {
      console.error("Error fetching quiz:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (quizResults.length === 0) {
      // console.log("Quiz not found");
      return res.status(404).json({ success: false, message: "Quiz not found" });
    }

    const quiz = quizResults[0];
    // console.log("Quiz found:", quiz.title);

    // Get attempt count
    db.query(
      `SELECT COUNT(*) as count FROM quiz_attempts WHERE quiz_id = ? AND student_id = ?`,
      [quizId, studentId],
      (err, countResult) => {
        if (err) {
          console.error("Error counting attempts:", err);
          return res.status(500).json({ success: false, message: "Database error" });
        }

        const attemptsMade = countResult[0].count;
        // console.log(`Attempts made: ${attemptsMade}`);

        // Check for existing in-progress attempt
        db.query(
          `SELECT id, attempt_number, started_at 
                     FROM quiz_attempts 
                     WHERE quiz_id = ? AND student_id = ? AND status = 'in_progress'
                     ORDER BY started_at DESC LIMIT 1`,
          [quizId, studentId],
          (err, existingAttempt) => {
            if (err) {
              console.error("Error checking existing attempt:", err);
              return res.status(500).json({ success: false, message: "Database error" });
            }

            if (existingAttempt.length > 0) {
              // Resume existing attempt
              const attemptId = existingAttempt[0].id;
              const attemptNumber = existingAttempt[0].attempt_number;
              const startedAt = existingAttempt[0].started_at;

              // console.log(`Resuming attempt ${attemptId}, number ${attemptNumber}`);

              // Check if attempt hasn't expired
              const elapsedMinutes = (new Date() - new Date(startedAt)) / (1000 * 60);
              if (elapsedMinutes >= quiz.time_limit) {
                // console.log("Time expired, creating new attempt");
                // Mark as abandoned
                db.query(
                  `UPDATE quiz_attempts SET status = 'abandoned' WHERE id = ?`,
                  [attemptId],
                  (err) => {
                    if (err) console.error("Error updating abandoned attempt:", err);
                  }
                );

                // Create new attempt
                createNewAttempt(quizId, studentId, attemptsMade + 1, quiz);
              } else {
                // Resume existing attempt
                getQuestionsForAttempt(attemptId, attemptNumber, startedAt, true, quiz);
              }
            } else {
              // Create new attempt
              // console.log("Creating new attempt");
              createNewAttempt(quizId, studentId, attemptsMade + 1, quiz);
            }
          }
        );

        function createNewAttempt(quizId, studentId, attemptNumber, quiz) {
          db.query(
            `INSERT INTO quiz_attempts (student_id, quiz_id, attempt_number, started_at, status) 
                         VALUES (?, ?, ?, NOW(), 'in_progress')`,
            [studentId, quizId, attemptNumber],
            (err, newAttempt) => {
              if (err) {
                console.error("Error creating new attempt:", err);
                return res.status(500).json({ success: false, message: "Database error" });
              }

              const attemptId = newAttempt.insertId;
              const startedAt = new Date();

              // console.log(`New attempt created: ${attemptId}`);

              getQuestionsForAttempt(attemptId, attemptNumber, startedAt, false, quiz);
            }
          );
        }

        function getQuestionsForAttempt(attemptId, attemptNumber, startedAt, isResume, quiz) {
          // Get questions already answered in this attempt
          db.query(
            `SELECT question_id FROM student_answers WHERE attempt_id = ?`,
            [attemptId],
            (err, answeredQuestions) => {
              if (err) {
                console.error("Error fetching answered questions:", err);
                return res.status(500).json({ success: false, message: "Database error" });
              }

              const answeredQuestionIds = answeredQuestions.map(a => a.question_id);
              // console.log(`Answered questions: ${answeredQuestionIds.length}`);

              // Get all questions for the quiz
              db.query(
                `SELECT 
                                    id,
                                    question_text,
                                    option_a,
                                    option_b,
                                    option_c,
                                    option_d,
                                    points
                                FROM questions 
                                WHERE quiz_id = ?
                                ORDER BY id ASC`,
                [quizId],
                (err, questions) => {
                  if (err) {
                    console.error("Error fetching questions:", err);
                    return res.status(500).json({ success: false, message: "Database error" });
                  }

                  // console.log(`Total questions: ${questions.length}`);

                  // Filter out answered questions if resuming
                  const unansweredQuestions = isResume
                    ? questions.filter(q => !answeredQuestionIds.includes(q.id))
                    : questions;

                  res.json({
                    success: true,
                    is_resume: isResume,
                    attempt_id: attemptId,
                    attempt_number: attemptNumber,
                    quiz: {
                      id: quiz.id,
                      title: quiz.title,
                      description: quiz.description,
                      time_limit: quiz.time_limit,
                      total_questions: quiz.total_questions,
                      module_name: quiz.module_name,
                      pass_score: quiz.pass_score,
                      max_attempts: quiz.max_attempts
                    },
                    questions: unansweredQuestions,
                    answered_count: answeredQuestionIds.length,
                    started_at: startedAt
                  });
                }
              );
            }
          );
        }
      }
    );
  });
});

// Submit an answer - FIXED
app.post('/api/v2/student/submit-answer', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const studentId = req.session.user.id;
  const { attempt_id, question_id, selected_option } = req.body;

  // console.log(`Submitting answer: attempt=${attempt_id}, question=${question_id}, option=${selected_option}`);

  if (!attempt_id || !question_id || !selected_option) {
    return res.status(400).json({ success: false, message: "Missing required fields" });
  }

  // Verify attempt belongs to student and is in progress
  const verifySql = `
        SELECT qa.*, q.correct_option, q.points, q.quiz_id
        FROM quiz_attempts qa
        INNER JOIN questions q ON q.id = ?
        WHERE qa.id = ? AND qa.student_id = ? AND qa.status = 'in_progress'
    `;

  db.query(verifySql, [question_id, attempt_id, studentId], (err, attempt) => {
    if (err) {
      console.error("Error verifying attempt:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (attempt.length === 0) {
      // console.log("Invalid attempt or question");
      return res.status(403).json({ success: false, message: "Invalid attempt or question" });
    }

    const att = attempt[0];
    const isCorrect = selected_option === att.correct_option;
    const score = isCorrect ? att.points : 0;

    // console.log(`Answer is ${isCorrect ? 'correct' : 'wrong'}, score: ${score}`);

    // Check if question already answered
    db.query(
      `SELECT id FROM student_answers WHERE attempt_id = ? AND question_id = ?`,
      [attempt_id, question_id],
      (err, existingAnswer) => {
        if (err) {
          console.error("Error checking existing answer:", err);
          return res.status(500).json({ success: false, message: "Database error" });
        }

        if (existingAnswer.length > 0) {
          // Update existing answer
          db.query(
            `UPDATE student_answers 
                         SET selected_option = ?, is_correct = ?, score = ?, answered_at = NOW()
                         WHERE attempt_id = ? AND question_id = ?`,
            [selected_option, isCorrect, score, attempt_id, question_id],
            (err, result) => {
              if (err) {
                console.error("Error updating answer:", err);
                return res.status(500).json({ success: false, message: "Database error" });
              }

              // console.log("Answer updated successfully");
              res.json({
                success: true,
                message: "Answer updated",
                is_correct: isCorrect,
                score: score
              });
            }
          );
        } else {
          // Insert new answer
          db.query(
            `INSERT INTO student_answers (attempt_id, student_id, quiz_id, question_id, selected_option, is_correct, score, answered_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, NOW())`,
            [attempt_id, studentId, att.quiz_id, question_id, selected_option, isCorrect, score],
            (err, result) => {
              if (err) {
                console.error("Error inserting answer:", err);
                return res.status(500).json({ success: false, message: "Database error" });
              }

              // console.log("Answer submitted successfully");
              res.json({
                success: true,
                message: "Answer submitted",
                is_correct: isCorrect,
                score: score
              });
            }
          );
        }
      }
    );
  });
});

// Complete quiz - FIXED
app.post('/api/v2/student/complete-quiz/:attemptId', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const studentId = req.session.user.id;
  const attemptId = req.params.attemptId;

  // console.log(`Completing attempt ${attemptId} for student ${studentId}`);

  // Verify attempt belongs to student
  const verifySql = `
        SELECT qa.*, q.pass_score 
        FROM quiz_attempts qa
        INNER JOIN quizzes q ON qa.quiz_id = q.id
        WHERE qa.id = ? AND qa.student_id = ? AND qa.status = 'in_progress'
    `;

  db.query(verifySql, [attemptId, studentId], (err, attempt) => {
    if (err) {
      console.error("Error verifying attempt:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (attempt.length === 0) {
      // console.log("Invalid attempt");
      return res.status(403).json({ success: false, message: "Invalid attempt" });
    }

    // Calculate total score
    db.query(
      `SELECT SUM(score) as total_score FROM student_answers WHERE attempt_id = ?`,
      [attemptId],
      (err, scoreResult) => {
        if (err) {
          console.error("Error calculating score:", err);
          return res.status(500).json({ success: false, message: "Database error" });
        }

        const totalScore = scoreResult[0].total_score || 0;
        const passed = totalScore >= attempt[0].pass_score;

        // console.log(`Total score: ${totalScore}, Passed: ${passed}`);

        // Update attempt
        db.query(
          `UPDATE quiz_attempts 
                     SET completed_at = NOW(), total_score = ?, passed = ?, status = 'completed'
                     WHERE id = ? AND student_id = ?`,
          [totalScore, passed, attemptId, studentId],
          (err, result) => {
            if (err) {
              console.error("Error completing quiz:", err);
              return res.status(500).json({ success: false, message: "Database error" });
            }

            // console.log("Quiz completed successfully");
            res.json({
              success: true,
              message: "Quiz completed successfully",
              total_score: totalScore,
              passed: passed,
              pass_score: attempt[0].pass_score
            });
          }
        );
      }
    );
  });
});

// Get quiz results - FIXED
app.get('/api/v2/student/quiz/:quizId/results', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }

  const studentId = req.session.user.id;
  const quizId = req.params.quizId;

  // console.log(`Fetching results for quiz ${quizId}, student ${studentId}`);

  // Get all attempts for this quiz
  const attemptsSql = `
        SELECT 
            qa.*,
            TIMESTAMPDIFF(MINUTE, qa.started_at, qa.completed_at) as time_taken
        FROM quiz_attempts qa
        WHERE qa.quiz_id = ? AND qa.student_id = ? AND qa.status = 'completed'
        ORDER BY qa.completed_at DESC
    `;

  db.query(attemptsSql, [quizId, studentId], (err, attempts) => {
    if (err) {
      console.error("Error fetching attempts:", err);
      return res.status(500).json({ success: false, message: "Database error" });
    }

    if (attempts.length === 0) {
      // console.log("No attempts found");
      return res.status(404).json({ success: false, message: "No attempts found" });
    }

    // console.log(`Found ${attempts.length} attempts`);

    // Get quiz info
    const quizSql = `
            SELECT 
                q.*,
                m.module_name,
                (SELECT COUNT(*) FROM questions WHERE quiz_id = q.id) as total_questions
            FROM quizzes q
            INNER JOIN lecturer_modules lm ON q.lecturer_module_id = lm.id
            INNER JOIN modules m ON lm.module_id = m.id
            WHERE q.id = ?
        `;

    db.query(quizSql, [quizId], (err, quizInfo) => {
      if (err) {
        console.error("Error fetching quiz info:", err);
        return res.status(500).json({ success: false, message: "Database error" });
      }

      // Get latest attempt details
      const latestAttempt = attempts[0];

      // Get detailed answers for latest attempt
      const answersSql = `
                SELECT 
                    sa.*,
                    q.question_text,
                    q.option_a,
                    q.option_b,
                    q.option_c,
                    q.option_d,
                    q.correct_option,
                    q.points
                FROM student_answers sa
                INNER JOIN questions q ON sa.question_id = q.id
                WHERE sa.attempt_id = ?
                ORDER BY q.id ASC
            `;

      db.query(answersSql, [latestAttempt.id], (err, answers) => {
        if (err) {
          console.error("Error fetching answers:", err);
          return res.status(500).json({ success: false, message: "Database error" });
        }

        // console.log(`Found ${answers.length} answers`);

        // Calculate statistics
        const totalQuestions = quizInfo[0].total_questions;
        const correctAnswers = answers.filter(a => a.is_correct).length;
        const wrongAnswers = answers.filter(a => !a.is_correct && a.selected_option).length;
        const unanswered = totalQuestions - answers.length;

        res.json({
          success: true,
          quiz_info: {
            id: quizInfo[0].id,
            title: quizInfo[0].title,
            description: quizInfo[0].description,
            module_name: quizInfo[0].module_name,
            time_limit: quizInfo[0].time_limit,
            pass_score: quizInfo[0].pass_score,
            max_attempts: quizInfo[0].max_attempts,
            total_questions: totalQuestions
          },
          all_attempts: attempts,
          latest_attempt: {
            id: latestAttempt.id,
            attempt_number: latestAttempt.attempt_number,
            started_at: latestAttempt.started_at,
            completed_at: latestAttempt.completed_at,
            total_score: latestAttempt.total_score,
            passed: latestAttempt.passed,
            time_taken: latestAttempt.time_taken
          },
          statistics: {
            correct_answers: correctAnswers,
            wrong_answers: wrongAnswers,
            unanswered: unanswered,
            accuracy: totalQuestions > 0 ? Math.round((correctAnswers / totalQuestions) * 100) : 0
          },
          answers: answers
        });
      });
    });
  });
});

// Add this to your backend routes file
app.get('/api/academic-staff', (req, res) => {
  const sql = `
    SELECT id, full_name, role, email, phone, image, bio, twitter, linkedin, 
           DATE_FORMAT(created_at, '%Y-%m-%d') as created_at,
           DATE_FORMAT(updated_at, '%Y-%m-%d') as updated_at
    FROM academic_staff 
    ORDER BY 
      CASE 
        WHEN role LIKE '%Head%' OR role LIKE '%Dean%' OR role LIKE '%Director%' THEN 1
        WHEN role LIKE '%Professor%' THEN 2
        WHEN role LIKE '%Associate%' THEN 3
        WHEN role LIKE '%Assistant%' THEN 4
        WHEN role LIKE '%Lecturer%' THEN 5
        ELSE 6
      END,
      full_name ASC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Academic staff fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json(results);
  });
});

// Add these routes to your backend file

// GET all staff for admin
app.get("/api/v2/admin/staff", (req, res) => {
  const sql = `
    SELECT id, full_name, role, email, phone, image, bio, twitter, linkedin, 
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM academic_staff 
    ORDER BY created_at DESC
  `;

  db.query(sql, (err, results) => {
    if (err) {
      console.error("Admin staff fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    res.json({
      success: true,
      data: results
    });
  });
});

// GET single staff member
app.get("/api/v2/admin/staff/:id", (req, res) => {
  const { id } = req.params;
  
  const sql = `
    SELECT id, full_name, role, email, phone, image, bio, twitter, linkedin, 
           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') as created_at,
           DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') as updated_at
    FROM academic_staff 
    WHERE id = ?
  `;

  db.query(sql, [id], (err, results) => {
    if (err) {
      console.error("Single staff fetch error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }
    
    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Staff member not found"
      });
    }
    
    res.json({
      success: true,
      data: results[0]
    });
  });
});

// CREATE new staff member
app.post("/api/v2/admin/staff", upload.single("image"), (req, res) => {
  const { full_name, role, email, phone, bio, twitter, linkedin } = req.body;
  const image = req.file ? req.file.filename : null;

  if (!full_name || !email) {
    return res.status(400).json({
      success: false,
      message: "Name and email are required"
    });
  }

  const sql = `
    INSERT INTO academic_staff (full_name, role, email, phone, image, bio, twitter, linkedin, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
  `;

  db.query(sql, [full_name, role, email, phone, image, bio, twitter, linkedin], (err, result) => {
    if (err) {
      console.error("Staff creation error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    res.status(201).json({
      success: true,
      message: "Staff member created successfully",
      data: {
        id: result.insertId,
        full_name,
        role,
        email,
        phone,
        image,
        bio,
        twitter,
        linkedin
      }
    });
  });
});

// UPDATE staff member
app.put("/api/v2/admin/staff/:id", upload.single("image"), (req, res) => {
  const { id } = req.params;
  const { full_name, role, email, phone, bio, twitter, linkedin } = req.body;
  const image = req.file ? req.file.filename : null;

  // First get the current image if no new image is uploaded
  let sql = "SELECT image FROM academic_staff WHERE id = ?";
  
  db.query(sql, [id], (err, results) => {
    if (err) {
      console.error("Staff fetch for update error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Staff member not found"
      });
    }

    const currentImage = results[0].image;
    const finalImage = image || currentImage;

    const updateSql = `
      UPDATE academic_staff 
      SET full_name = ?, role = ?, email = ?, phone = ?, image = ?, bio = ?, twitter = ?, linkedin = ?, updated_at = NOW()
      WHERE id = ?
    `;

    db.query(updateSql, [full_name, role, email, phone, finalImage, bio, twitter, linkedin, id], (err, result) => {
      if (err) {
        console.error("Staff update error:", err);
        return res.status(500).json({
          success: false,
          message: "Database error"
        });
      }

      res.json({
        success: true,
        message: "Staff member updated successfully"
      });
    });
  });
});

// DELETE staff member
app.delete("/api/v2/admin/staff/:id", (req, res) => {
  const { id } = req.params;

  const sql = "DELETE FROM academic_staff WHERE id = ?";

  db.query(sql, [id], (err, result) => {
    if (err) {
      console.error("Staff deletion error:", err);
      return res.status(500).json({
        success: false,
        message: "Database error"
      });
    }

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: "Staff member not found"
      });
    }

    res.json({
      success: true,
      message: "Staff member deleted successfully"
    });
  });
});
// ----------- START SERVER -----------
const port = process.env.PORT || 5000;
app.listen(port, () => console.log(`Server running on port ${port}`));