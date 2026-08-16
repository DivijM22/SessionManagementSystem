const {Schema,model}=require('mongoose');
const bcrypt=require('bcrypt');

const userSchema=new Schema({
    name : {
        type : String,
        required : true
    },
    username : {
        type : String,
        required : true,
        unique : true,
        match : [/^[a-zA-Z0-9][a-zA-Z0-9._-]{2,19}$/,'Enter a valid username']
    },
    email : {
        type : String,
        lowercase : true,
        unique : true,
        required : true,
        match : [/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/,'Enter a valid email']
    },
    password : {
        type : String,
        required : true
    },
    emailVerified : {
        type : Boolean,
        default : false
    },
    sessions : [{
        sessionId : {
            type : String,
            required : true
        },
        expiresAt : {
            type : Date,
            default : ()=>new Date(Date.now()+7*24*3600*1000)
        },
        absoluteExpiresAt : {
            type : Date,
            default : ()=>new Date(Date.now()+30*24*3600*1000)
        },
        deviceId : {
            type : String,
            required : true
        }
    }]
},{timestamps : true});

userSchema.methods.matchPassword=async function(password){
    return bcrypt.compare(password,this.password);
}

userSchema.index({'sessions.sessionId' : 1});

module.exports=model('User',userSchema);