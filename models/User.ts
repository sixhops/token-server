import mongoose, { Document, Model, Schema } from 'mongoose';
import bcrypt from 'bcrypt';

export interface IUser extends Document {
  name: string;
  email: string;
  password: string;
  authenticated(password: string): boolean;
}

interface IUserModel extends Model<IUser> {}

const userSchema = new Schema<IUser>(
  {
    name: {
      type: String,
      required: [true, 'You must enter a name'],
      minlength: [1, 'Name must be between 1 and 99 characters'],
      maxlength: [99, 'Name must be between 1 and 99 characters'],
    },
    // bcrypt truncates at 72 bytes; we allow up to 99 chars for UX but only 72 bytes are used for hashing
    password: {
      type: String,
      required: [true, 'You must enter a password'],
      minlength: [8, 'Password must be between 10 and 128 characters'],
      maxlength: [99, 'Password must be between 10 and 128 characters'],
    },
    email: {
      type: String,
      required: [true, 'You must enter an email'],
      minlength: [5, 'Email must be between 5 and 99 characters'],
      maxlength: [99, 'Email must be between 5 and 99 characters'],
    },
  },
  { _id: true }
);

userSchema.set('toObject', {
  transform: function (_doc, ret) {
    return {
      _id: ret._id,
      email: ret.email,
      name: ret.name,
    };
  },
});

userSchema.methods.authenticated = function (password: string): boolean {
  return bcrypt.compareSync(password, this.password);
};

userSchema.pre('save', function (next) {
  if (this.isNew) {
    const hash = bcrypt.hashSync(this.password, 12);
    this.password = hash;
  }
  next();
});

const User: IUserModel = mongoose.model<IUser, IUserModel>('User', userSchema);

export default User;
