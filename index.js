require('dotenv').config();
const express=require('express');
const {google}=require('googleapis');
const cors=require('cors');

const oauth2Client=new google.auth.OAuth2(
    process.env.GMAIL_CLIENT_ID,
    process.env.GMAIL_CLIENT_SECRET
);

oauth2Client.setCredentials({
    refresh_token : process.env.GMAIL_REFRESH_TOKEN
})

const gmail=google.gmail({
    version : "v1",
    auth : oauth2Client
});

const port=4000;
const app=express();

app.use(express.json());
app.use(cors());

async function sendEmail(to,subject,body){
    const message = [
        `To: ${to}`,
        `Subject: ${subject}`,
        `Content-Type: text/plain; charset=utf-8`,
        "",
        body
    ].join("\n");
    const encodedMessage=Buffer.from(message).toString('base64url');

    const res=await gmail.users.messages.send({
        userId : "me",
        requestBody : {
            raw : encodedMessage
        }
    });
    console.log(res.data);
    return res.data;
}

app.post('/api/mail',async (req,res)=>{
    const {email,subject,body}=req.body;
    console.log(req.headers);
    if(!email || !subject || !body) return res.status(400).json({
        success : false,
        message : 'Incomplete credentials'
    });
    try{
        await sendEmail(email,subject,body);
    }catch(err){
        console.log(Object.keys(err));
        console.dir(err, { depth: null });
        console.log(err.message);
        console.log(err);
        const message=err.message ?? 'Something went wrong. Please try again';
        return res.status(500).json({
            success : false,
            message
        });
    }
    return res.status(200).json({
        success : true,
        message : 'Email sent successfully'
    });
});

app.post('/api/auth/otp',async (req,res)=>{
    const {email}=req.body;
    if(!email) return res.status(400).json({
        success : false,
        message : 'Invalid email'
    });

});

app.listen(port,()=>console.log("Server is listening on port",port));